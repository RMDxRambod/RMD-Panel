#!/usr/bin/env bash
# Update an existing Linux WhitePrivateDns service without running the fresh installer.
# The release tag is mandatory so a script fetched from one release cannot silently
# install a binary or version file from a different, moving release.
set -Eeuo pipefail
umask 077

die() { printf 'Error: %s\n' "$*" >&2; exit 1; }
fsync_path() {
    if command -v python3 >/dev/null 2>&1; then
        python3 -c 'import os,sys
fd=os.open(sys.argv[1], os.O_RDONLY)
try: os.fsync(fd)
finally: os.close(fd)' "$1" 2>/dev/null && return 0
    fi
    sync "$1" 2>/dev/null || true
}
atomic_replace() { # atomic_replace <tmp> <dest>
    fsync_path "$1"
    mv -f -- "$1" "$2" || return 1
    fsync_path "$(dirname "$2")"
}
info() { printf '%s\n' "$*"; }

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

TEST_MODE="${WHITEPRIVATEDNS_TEST_MODE:-0}"
if [[ "$TEST_MODE" != '1' ]]; then
    [[ "${EUID}" -eq 0 ]] || die 'Run as root (or use sudo).'
fi
for command in curl sha256sum tar mktemp systemctl install; do
    command -v "$command" >/dev/null 2>&1 || die "Required command missing: $command"
done

INSTALL_DIR="${WHITEPRIVATEDNS_INSTALL_DIR:-/opt/whiteprivatedns}"
BACKUP_DIR="${WHITEPRIVATEDNS_BACKUP_DIR:-/root}"
SERVICE='whiteprivatedns'
if [[ "$TEST_MODE" == '1' ]]; then
    # Tests run with disposable paths and a fake service, including on Git Bash.
    # The physical root must be a direct child of /tmp with our test prefix.
    # An explicit, exact child layout prevents this mode from targeting /opt
    # or the production service even if the invoking process is privileged.
    TEST_ROOT="${WHITEPRIVATEDNS_TEST_ROOT:-}"
    [[ -n "$TEST_ROOT" && -d "$TEST_ROOT" && ! -L "$TEST_ROOT" ]] || die 'Test mode requires a disposable test root.'
    TEST_ROOT="$(cd "$TEST_ROOT" && pwd -P)"
    TMP_ROOT="$(cd /tmp && pwd -P)"
    [[ "$TEST_ROOT" == "$TMP_ROOT"/wpdns-update-test-* && "$INSTALL_DIR" == "$TEST_ROOT/install" && "$BACKUP_DIR" == "$TEST_ROOT/backups" ]] || die 'Test mode requires the exact disposable /tmp install and backup paths.'
    SERVICE='whiteprivatedns-test'
fi
REF="${WHITEPRIVATEDNS_REF:-}"
# The update source is pinned in production: an env-configurable repository
# or download base would let the self-updater be pointed at a fork and
# replace the installed binary. Only the guarded test mode (disposable /tmp
# root, fake service) may substitute fixture sources.
if [[ "$TEST_MODE" == '1' ]]; then
    REPOSITORY="${WHITEPRIVATEDNS_REPOSITORY:-RMDxRambod/RMD-Panel}"
else
    REPOSITORY='RMDxRambod/RMD-Panel'
fi
HEALTH_WAIT="${WHITEPRIVATEDNS_HEALTH_WAIT_SECONDS:-5}"

[[ "$INSTALL_DIR" == /* && "$INSTALL_DIR" != '/' && "$INSTALL_DIR" != *'/../'* && "$INSTALL_DIR" != */.. && "$INSTALL_DIR" != *'/./'* ]] || die 'Install directory must be an absolute, non-root path without parent traversal.'
[[ "$BACKUP_DIR" == /* && -d "$BACKUP_DIR" && ! -L "$BACKUP_DIR" ]] || die 'Backup directory must be an existing, real absolute directory.'
[[ "$REF" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9][A-Za-z0-9.-]*)?$ ]] || die 'Set WHITEPRIVATEDNS_REF to an exact release tag, such as v2.2.0-beta.8.'
[[ "$REPOSITORY" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || die 'WHITEPRIVATEDNS_REPOSITORY must be owner/repository.'
[[ "$HEALTH_WAIT" =~ ^[0-9]+$ ]] || die 'WHITEPRIVATEDNS_HEALTH_WAIT_SECONDS must be an integer.'
[[ -d "$INSTALL_DIR" && ! -L "$INSTALL_DIR" && -x "$INSTALL_DIR/whiteprivatedns" && ! -L "$INSTALL_DIR/whiteprivatedns" && -f "$INSTALL_DIR/config.json" ]] || die "No complete WhitePrivateDns installation at $INSTALL_DIR."
[[ ! -L "$INSTALL_DIR/version.json" ]] || die 'Refusing to replace a symlinked version.json.'
for state_path in config.json data.db master.key data.db-wal data.db-shm certs; do
    [[ ! -L "$INSTALL_DIR/$state_path" ]] || die "Refusing to back up symlinked state path: $state_path"
done
[[ "$(systemctl show "$SERVICE" --property=LoadState --value 2>/dev/null)" == 'loaded' ]] || die 'whiteprivatedns.service is not loaded by systemd.'
# One updater at a time: concurrent runs must not interleave
# stop/backup/replace/rollback on the same install.
command -v flock >/dev/null 2>&1 \
    || die 'flock is unavailable and the update lock cannot be taken; nothing was changed. Install util-linux and re-run.'
if [[ "$TEST_MODE" == '1' ]]; then
    secure_lock_open 9 "$TEST_ROOT/install.lock" root \
        || die 'The update lock file is unsafe (symlink, wrong owner/permissions or unwritable); refusing to continue without a lock. Nothing was changed.'
else
    # Shared per-install lock with install.sh/uninstall/
    # restore/migrate on this legacy layout.
    secure_lock_open 9 /run/lock/whiteprivatedns-install.lock root \
        || die 'The update lock file is unsafe (symlink, wrong owner/permissions or unwritable); refusing to continue without a lock. Nothing was changed.'
fi
flock -n 9 || die 'Another update is already running; nothing was changed.'

case "$(uname -m)" in
    x86_64|amd64) ARCH='amd64' ;;
    aarch64|arm64) ARCH='arm64' ;;
    *) die "Unsupported Linux architecture: $(uname -m)" ;;
esac
if [[ "$TEST_MODE" != '1' ]]; then
    [[ "$(uname -s)" == 'Linux' ]] || die 'This updater supports Linux systemd installations only.'
fi

if [[ "$TEST_MODE" == '1' ]]; then
    RELEASE_BASE="${WHITEPRIVATEDNS_RELEASE_BASE:-https://github.com/${REPOSITORY}/releases/download/${REF}}"
    RAW_BASE="${WHITEPRIVATEDNS_RAW_BASE:-https://raw.githubusercontent.com/${REPOSITORY}/${REF}}"
else
    RELEASE_BASE="https://github.com/${REPOSITORY}/releases/download/${REF}"
    RAW_BASE="https://raw.githubusercontent.com/${REPOSITORY}/${REF}"
fi
[[ "$RELEASE_BASE" == https://* && "$RAW_BASE" == https://* ]] || die 'Download base URLs must use HTTPS.'
RELEASE_BASE="${RELEASE_BASE%/}"
RAW_BASE="${RAW_BASE%/}"
ASSET="rmd-panel-linux-${ARCH}"

DL_DIR="$(pick_binary_download_dir || true)"
[ -n "${DL_DIR}" ] || die 'No usable download directory: /tmp, /var/tmp and /root are all noexec, unwritable or nearly full. Free space or set TMPDIR to an executable directory with >=96MB free; existing installation was not touched.'
DOWNLOAD_DIR="$(mktemp -d "${DL_DIR}/whiteprivatedns-update.XXXXXXXX")"
STAGE_DIR=''
BACKUP_ARCHIVE=''
# Round 14: rollback journal. Extracting the backup tar over
# the install restored changed files but never removed files
# the NEW version created (data.db-wal/-shm beside a restored
# data.db, a tls-mode.desired marker, admin-path, update
# state, new certs) -- the old binary then booted on a mixed
# set. The journal (beside the backup, written + fsynced
# before anything changes) records the exact pre-update set
# of state files; rollback removes anything in that set the
# journal does not list, like restore.sh's journaled swap.
# A journal left behind means a rollback was interrupted:
# refuse to start another update over it.
ROLLBACK_JOURNAL=''
STATE_NAMES=(data.db-wal data.db-shm version.json admin-path.txt \
    .update-state.json .update-operation.json .update-request.json \
    default-node.desired tls-mode.desired tls-mode.current \
    rmd-panel.prev whiteprivatedns.prev)
BACKUP_READY=0
WAS_ACTIVE=0
SERVICE_TOUCHED=0
CHANGED=0
HAD_VERSION=0
if [[ -e "$INSTALL_DIR/version.json" ]]; then HAD_VERSION=1; fi
if systemctl is-active --quiet "$SERVICE"; then WAS_ACTIVE=1; fi
# Round 9: the download can take minutes; WAS_ACTIVE read at
# the start goes stale. A service started meanwhile was never
# stopped (inconsistent backup, old process kept serving the
# old binary after replace, no health check), and one stopped
# meanwhile got resurrected. Re-read right before stop/start.
refresh_was_active() {
    if systemctl is-active --quiet "$SERVICE"; then
        WAS_ACTIVE=1
    else
        WAS_ACTIVE=0
    fi
}

cleanup() {
    local code=$? rollback_ok=1
    trap - EXIT INT TERM
    set +e
    if (( code != 0 && CHANGED == 0 && ${#ROLLBACK_JOURNAL} > 0 )); then
        # Nothing was replaced yet: the journal is obsolete,
        # not an interrupted rollback.
        rm -f -- "$ROLLBACK_JOURNAL"
    fi
    if (( code != 0 && CHANGED && BACKUP_READY )); then
        info 'Update failed; restoring the pre-update installation from the verified backup.' >&2
        systemctl stop "$SERVICE" >/dev/null 2>&1 || true
        if (( HAD_VERSION == 0 )); then rm -f -- "$INSTALL_DIR/version.json"; fi
        if tar -xzf "$BACKUP_ARCHIVE" -C "$(dirname "$INSTALL_DIR")"; then
            # Clean rollback: drop state files the new version
            # created that the pre-update set did not have.
            if [[ -n "$ROLLBACK_JOURNAL" && -f "$ROLLBACK_JOURNAL" ]]; then
                while IFS= read -r _name; do
                    case "$_name" in
                        present:*) : ;;
                        absent:*)
                            _f="${_name#absent:}"
                            case "$_f" in
                                */*|..|.|'') : ;;
                                *) rm -f -- "$INSTALL_DIR/$_f" ;;
                            esac ;;
                        cert-absent:*)
                            _f="${_name#cert-absent:}"
                            case "$_f" in
                                *..*|/*|'') : ;;
                                *) rm -f -- "$INSTALL_DIR/certs/$_f" ;;
                            esac ;;
                    esac
                done < "$ROLLBACK_JOURNAL"
                # Cert files the new version created that the
                # journal's cert list does not name.
                if [[ -d "$INSTALL_DIR/certs" && ! -L "$INSTALL_DIR/certs" ]]; then
                    while IFS= read -r _f; do
                        _rel="${_f#"$INSTALL_DIR"/certs/}"
                        grep -qxF "cert-present:$_rel" "$ROLLBACK_JOURNAL" 2>/dev/null \
                            || rm -f -- "$_f"
                    done <<EOF_CERTS
$(find "$INSTALL_DIR/certs" \( -type f -o -type l \) 2>/dev/null)
EOF_CERTS
                    find "$INSTALL_DIR/certs" -mindepth 1 -type d -empty -delete 2>/dev/null || true
                fi
                rm -f -- "$ROLLBACK_JOURNAL"
            fi
        else
            rollback_ok=0
            # The archive remains on disk. Recover the executable and version
            # from the staged copies when extraction itself is unavailable.
            if [[ -f "$STAGE_DIR/old-binary" ]]; then
                cp -p -- "$STAGE_DIR/old-binary" "$INSTALL_DIR/whiteprivatedns" || true
            fi
            if (( HAD_VERSION )) && [[ -f "$STAGE_DIR/old-version.json" ]]; then
                cp -p -- "$STAGE_DIR/old-version.json" "$INSTALL_DIR/version.json" || true
            fi
            printf 'Automatic data rollback failed. Keep the service stopped and restore %s manually.\n' "$BACKUP_ARCHIVE" >&2
        fi
    fi
    if (( code != 0 && SERVICE_TOUCHED && WAS_ACTIVE && rollback_ok )); then
        if ! systemctl start "$SERVICE"; then
            printf 'The previous service could not restart. Backup: %s\n' "$BACKUP_ARCHIVE" >&2
        fi
    fi
    if [[ -n "$STAGE_DIR" ]]; then
        rm -f -- "$STAGE_DIR/next-binary" "$STAGE_DIR/next-version.json" "$STAGE_DIR/old-binary" "$STAGE_DIR/old-version.json"
        rmdir -- "$STAGE_DIR" 2>/dev/null || true
    fi
    rm -f -- "$DOWNLOAD_DIR/binary" "$DOWNLOAD_DIR/SHA256SUMS.txt" "$DOWNLOAD_DIR/version.json"
    rmdir -- "$DOWNLOAD_DIR" 2>/dev/null || true
    exit "$code"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

for _journal in "$BACKUP_DIR"/whiteprivatedns-update-*.journal; do
    [[ -e "$_journal" ]] || continue
    die "A previous update rollback journal exists at $_journal; that rollback may have been interrupted mid-restore. Inspect it and the backup it names, finish or undo that rollback by hand, then remove the journal. Nothing was changed."
done

info "Downloading $REF for Linux $ARCH..."
curl -fsSL --proto '=https' --proto-redir '=https' --retry 3 --connect-timeout 15 --max-time 900 --max-filesize 268435456 --speed-limit 1024 --speed-time 60 \
    "${RELEASE_BASE}/${ASSET}" -o "$DOWNLOAD_DIR/binary" || die 'Binary download failed. Existing installation was not touched.'
curl -fsSL --proto '=https' --proto-redir '=https' --retry 3 --connect-timeout 15 --max-time 120 --max-filesize 1048576 \
    "${RELEASE_BASE}/SHA256SUMS.txt" -o "$DOWNLOAD_DIR/SHA256SUMS.txt" || die 'Checksum download failed. Existing installation was not touched.'
curl -fsSL --proto '=https' --proto-redir '=https' --retry 3 --connect-timeout 15 --max-time 120 --max-filesize 1048576 \
    "${RAW_BASE}/version.json" -o "$DOWNLOAD_DIR/version.json" || die 'Version metadata download failed. Existing installation was not touched.'

EXPECTED_SHA="$(awk -v name="$ASSET" '{ f=$2; sub(/^\*/, "", f); sub(/^\.\//, "", f); if (f == name) print $1 }' "$DOWNLOAD_DIR/SHA256SUMS.txt")"
ACTUAL_SHA="$(sha256sum "$DOWNLOAD_DIR/binary" | awk '{ print $1 }')"
[[ "$EXPECTED_SHA" =~ ^[A-Fa-f0-9]{64}$ && "${EXPECTED_SHA,,}" == "${ACTUAL_SHA,,}" ]] || die 'Binary SHA-256 mismatch. Existing installation was not touched.'
chmod 0700 "$DOWNLOAD_DIR/binary"
VERSION_OUTPUT="$(timeout 5 "$DOWNLOAD_DIR/binary" -version)" || die 'Downloaded binary failed its version check.'
[[ "$VERSION_OUTPUT" == "WhitePrivateDns $REF (hash:"* ]] || die "Downloaded binary reports '$VERSION_OUTPUT', expected $REF."
META_VERSION="$(sed -n 's/.*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$DOWNLOAD_DIR/version.json" | head -n 1)"
META_CHANNEL="$(sed -n 's/.*"channel"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$DOWNLOAD_DIR/version.json" | head -n 1)"
META_CODENAME="$(sed -n 's/.*"codename"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$DOWNLOAD_DIR/version.json" | head -n 1)"
[[ "$META_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && "$META_CHANNEL" =~ ^[A-Za-z0-9.-]*$ && "$META_CODENAME" =~ ^[A-Za-z0-9][A-Za-z0-9\ _-]*$ ]] || die 'Invalid version metadata.'
META_REF="v${META_VERSION}"
if [[ -n "$META_CHANNEL" ]]; then META_REF="${META_REF}-${META_CHANNEL}"; fi
[[ "$META_REF" == "$REF" ]] || die "Version metadata reports $META_REF, expected $REF."
META_HASH="$(printf '{"channel":"%s","codename":"%s","version":"%s"}' "$META_CHANNEL" "$META_CODENAME" "$META_VERSION" | sha256sum | cut -c 1-8)"
[[ "$VERSION_OUTPUT" == *"(hash:${META_HASH})"* ]] || die 'Version metadata hash does not match the binary.'
info "Verified release binary SHA-256: $ACTUAL_SHA"

# Required disk space + the archive file itself (mktemp, 0600)
# BEFORE stopping the service (round 8): backup of the whole
# install + staged old/new binaries must fit, or the running
# service stays up and nothing changes.
# Round 13: backup space is checked on the backup
# filesystem and staging space on the INSTALL filesystem;
# the old single check measured everything against
# BACKUP_DIR, so a full install filesystem passed.
_kb_of() {
    local _kb
    _kb="$(du -sk "$1" 2>/dev/null | awk '{print $1}')"
    case "$_kb" in ''|*[!0-9]*) _kb=0 ;; esac
    printf '%s' "$_kb"
}
BACKUP_NEED_KB=$((16384 + $(_kb_of "$INSTALL_DIR")))
STAGING_NEED_KB=$((16384 + $(_kb_of "$DOWNLOAD_DIR/binary") + $(_kb_of "$INSTALL_DIR/whiteprivatedns")))
BACKUP_DEV="$(df -Pk "$BACKUP_DIR" 2>/dev/null | awk 'NR==2 {print $1}')"
INSTALL_DEV="$(df -Pk "$INSTALL_DIR" 2>/dev/null | awk 'NR==2 {print $1}')"
if [[ -n "$BACKUP_DEV" && "$BACKUP_DEV" == "$INSTALL_DEV" ]]; then
    BACKUP_NEED_KB=$((BACKUP_NEED_KB + STAGING_NEED_KB))
    STAGING_NEED_KB=0
fi
FREE_KB="$(df -Pk "$BACKUP_DIR" 2>/dev/null | awk 'NR==2 {print $4}')"
case "$FREE_KB" in
    ''|*[!0-9]*) : ;;
    *)
        if (( FREE_KB < BACKUP_NEED_KB )); then
            die "Not enough free disk space for the update backup (need about ${BACKUP_NEED_KB} KB, have ${FREE_KB} KB). The service was not stopped and nothing was changed."
        fi ;;
esac
if (( STAGING_NEED_KB > 0 )); then
    INSTALL_FREE_KB="$(df -Pk "$INSTALL_DIR" 2>/dev/null | awk 'NR==2 {print $4}')"
    case "$INSTALL_FREE_KB" in
        ''|*[!0-9]*) : ;;
        *)
            if (( INSTALL_FREE_KB < STAGING_NEED_KB )); then
                die "Not enough free disk space for update staging in $INSTALL_DIR (need about ${STAGING_NEED_KB} KB, have ${INSTALL_FREE_KB} KB). The service was not stopped and nothing was changed."
            fi ;;
    esac
fi
BACKUP_ARCHIVE="$(mktemp "$BACKUP_DIR/whiteprivatedns-update-XXXXXXXX.tar.gz")" \
    || die 'Could not create the backup archive; the service was not stopped and nothing was changed.'
chmod 600 "$BACKUP_ARCHIVE"
# Stop before filling the archive so SQLite state and related
# files are a consistent snapshot. An initially inactive
# service remains inactive. State is re-read NOW, after the
# download (round 9).
refresh_was_active
if (( WAS_ACTIVE )); then
    SERVICE_TOUCHED=1
    systemctl stop "$SERVICE" || die 'Could not stop the service; no files were replaced.'
    if systemctl is-active --quiet "$SERVICE"; then
        die 'Service remained active after stop; no files were replaced.'
    fi
fi
tar -C "$(dirname "$INSTALL_DIR")" -czf "$BACKUP_ARCHIVE" -- "$(basename "$INSTALL_DIR")" || die 'Backup failed; no files were replaced.'
tar -tzf "$BACKUP_ARCHIVE" >/dev/null || die 'Backup verification failed; no files were replaced.'
fsync_archive "$BACKUP_ARCHIVE" || die 'Backup could not be fsynced; no files were replaced.'
# Round 10: a manual start DURING the backup (service was
# inactive, so we never stopped it) made the archive an
# inconsistent live copy, and the still-running old process
# then made the final `systemctl start` a no-op -- identity
# health probed the OLD binary, declared the healthy update
# failed and rolled it back. Detect it, stop it, and retake
# the backup from the stopped install.
if (( SERVICE_TOUCHED == 0 )) && systemctl is-active --quiet "$SERVICE"; then
    info 'Service was started manually during the update; stopping it and retaking a consistent backup.'
    WAS_ACTIVE=1
    SERVICE_TOUCHED=1
    systemctl stop "$SERVICE" || die 'Could not stop the manually started service; no files were replaced.'
    if systemctl is-active --quiet "$SERVICE"; then
        die 'Service remained active after stop; no files were replaced.'
    fi
    tar -C "$(dirname "$INSTALL_DIR")" -czf "$BACKUP_ARCHIVE" -- "$(basename "$INSTALL_DIR")" || die 'Backup failed; no files were replaced.'
    tar -tzf "$BACKUP_ARCHIVE" >/dev/null || die 'Backup verification failed; no files were replaced.'
    fsync_archive "$BACKUP_ARCHIVE" || die 'Backup could not be fsynced; no files were replaced.'
fi
BACKUP_READY=1
info "Backup: $BACKUP_ARCHIVE"
info "Backup SHA-256: $(sha256sum "$BACKUP_ARCHIVE" | awk '{ print $1 }')"

# Stage on the installation filesystem. mv is atomic for each file there.
# Write the rollback journal now that the backup is verified
# and before the first replacement: present/absent for every
# state name plus the exact cert file list.
ROLLBACK_JOURNAL="${BACKUP_ARCHIVE%.tar.gz}.journal"
{
    printf 'backup:%s\n' "$BACKUP_ARCHIVE"
    for _name in "${STATE_NAMES[@]}"; do
        if [[ -e "$INSTALL_DIR/$_name" || -L "$INSTALL_DIR/$_name" ]]; then
            printf 'present:%s\n' "$_name"
        else
            printf 'absent:%s\n' "$_name"
        fi
    done
    if [[ -d "$INSTALL_DIR/certs" && ! -L "$INSTALL_DIR/certs" ]]; then
        find "$INSTALL_DIR/certs" \( -type f -o -type l \) 2>/dev/null \
            | while IFS= read -r _f; do
                printf 'cert-present:%s\n' "${_f#"$INSTALL_DIR"/certs/}"
              done
    fi
} > "$ROLLBACK_JOURNAL" || die 'Could not write the rollback journal; no files were replaced.'
chmod 600 "$ROLLBACK_JOURNAL"
fsync_path "$ROLLBACK_JOURNAL"
fsync_path "$BACKUP_DIR"
STAGE_DIR="$(mktemp -d "$INSTALL_DIR/.update.XXXXXXXX")"
cp -p -- "$INSTALL_DIR/whiteprivatedns" "$STAGE_DIR/old-binary"
if (( HAD_VERSION )); then cp -p -- "$INSTALL_DIR/version.json" "$STAGE_DIR/old-version.json"; fi
install -m 0755 "$DOWNLOAD_DIR/binary" "$STAGE_DIR/next-binary"
install -m 0644 "$DOWNLOAD_DIR/version.json" "$STAGE_DIR/next-version.json"
CHANGED=1
atomic_replace "$STAGE_DIR/next-binary" "$INSTALL_DIR/whiteprivatedns" \
    || die 'Installing the new binary failed; rolling back.'
atomic_replace "$STAGE_DIR/next-version.json" "$INSTALL_DIR/version.json" \
    || die 'Installing version metadata failed; rolling back.'

# Re-read before start too (round 9): if the service was
# started during backup/replace, the old process is still
# serving from the replaced binary; restart it onto the new
# binary and health-check it. If we stopped it ourselves
# (SERVICE_TOUCHED), inactive here is expected.
UNEXPECTED_ACTIVE=0
if (( SERVICE_TOUCHED == 0 )); then
    refresh_was_active
    if (( WAS_ACTIVE )); then UNEXPECTED_ACTIVE=1; fi
fi
if (( WAS_ACTIVE )); then
    # A manual start after our stop (round 10) leaves the OLD
    # binary's process serving from the replaced inode:
    # `systemctl start` would no-op and identity health would
    # roll back a healthy update. Restart whenever anything is
    # already active so the process provably runs the new file.
    if (( UNEXPECTED_ACTIVE )) || systemctl is-active --quiet "$SERVICE"; then
        systemctl restart "$SERVICE" || die 'New service failed to start.'
    else
        systemctl start "$SERVICE" || die 'New service failed to start.'
    fi
    # Health = panel port answering, not merely "active": the
    # daemon may spend up to 90s (IP certificate) or 5 minutes
    # (domain certificate) in synchronous issuance BEFORE the
    # panel port binds, while systemd already reports it active.
    # A short fixed probe rolls back healthy updates on slow
    # servers. Deadline-based, fail-fast on a dead unit.
    PANEL_PORT="$(sed -n 's/.*"web_port":[[:space:]]*\([0-9]*\).*/\1/p' "$INSTALL_DIR/config.json" | head -n 1)"
    HEALTH_DEADLINE_SEC="${WHITEPRIVATEDNS_HEALTH_DEADLINE_SECONDS:-390}"
    [[ "$HEALTH_DEADLINE_SEC" =~ ^[0-9]+$ ]] || HEALTH_DEADLINE_SEC=390
    if (( HEALTH_WAIT > HEALTH_DEADLINE_SEC )); then
        HEALTH_DEADLINE_SEC="$HEALTH_WAIT"
    fi
    HEALTH_DEADLINE=$(( $(date +%s) + HEALTH_DEADLINE_SEC ))
    answered=0
    inactive_since=0
    consecutive=0
    last_pid=""
    # Identity health, same as the panel installer: unit active
    # + version endpoint under the hidden admin path answering
    # 200 with THIS release's version + listener owned by the
    # unit, several consecutive probes. Any HTTP answer (foreign
    # process on the port, panel 500) used to count as healthy.
    admin_path=""
    if [[ -f "$INSTALL_DIR/admin-path.txt" ]]; then
        admin_path="$(head -n 1 "$INSTALL_DIR/admin-path.txt" | tr -d '[:space:]')"
    fi
    while :; do
        if systemctl is-active --quiet "$SERVICE"; then
            inactive_since=0
            main_pid="$(systemctl show "$SERVICE" --property=MainPID --value 2>/dev/null || true)"
            # Admin path + DB port from the control socket when up.
            db_port=""
            if [[ -S /run/whiteprivatedns/control.sock ]] \
                && command -v python3 >/dev/null 2>&1; then
                settings="$(python3 - <<'PYEOF' 2>/dev/null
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
)"
                db_port="${settings%% *}"
                ctrl_admin="${settings#* }"
                [[ "$ctrl_admin" != "$settings" && -n "$ctrl_admin" ]] \
                    && admin_path="$ctrl_admin"
            fi
            if [[ ! "$admin_path" =~ ^[0-9a-f]{16}$ ]]; then
                admin_path="$(journalctl -u "$SERVICE" --no-pager -n 300 2>/dev/null \
                    | grep -oE '/[0-9a-f]{16}/(dash|ui)/' | tail -n 1 | cut -d/ -f2 || true)"
            fi
            probe_ok=0
            for port in "$PANEL_PORT" "$db_port"; do
                [[ "$port" =~ ^[0-9]+$ ]] || continue
                [[ "$admin_path" =~ ^[0-9a-f]{16}$ ]] || continue
                for scheme in https http; do
                    out="$(curl -gsk --connect-timeout 2 --max-time 3 \
                        -w '\n%{http_code}' \
                        "${scheme}://127.0.0.1:${port}/${admin_path}/api/v2/version" \
                        2>/dev/null || true)"
                    code="$(printf '%s' "$out" | tail -n 1)"
                    [[ "$code" == '200' ]] || continue
                    body="$(printf '%s' "$out" | sed '$d')"
                    case "$body" in
                        *'"api":"v2"'*|*'"api": "v2"'*) : ;;
                        *) continue ;;
                    esac
                    version="$(printf '%s' "$body" \
                        | grep -oE '"version":\{"version":"[^"]+"' | head -n 1 \
                        | sed -n 's/.*:"\([^"]*\)"$/\1/p' || true)"
                    if [[ -z "$version" ]]; then
                        version="$(printf '%s' "$body" \
                            | grep -oE '"version":"[0-9]+\.[0-9]+\.[0-9]+[^"]*"' \
                            | head -n 1 | sed -n 's/.*:"\([^"]*\)"$/\1/p' || true)"
                    fi
                    want="${REF#v}"; want="${want%%-*}"
                    got="${version#v}"; got="${got%%-*}"
                    [[ -n "$got" && "$got" == "$want" ]] || continue
                    # Listener owner must be the unit's MainPID.
                    if command -v ss >/dev/null 2>&1 \
                        && [[ "$main_pid" =~ ^[0-9]+$ && "$main_pid" != '0' ]]; then
                        line="$(ss -tlnp 2>/dev/null \
                            | grep -E "[:.]${port}[[:space:]]" | head -n 1 || true)"
                        pid="$(printf '%s' "$line" \
                            | grep -oE 'pid=[0-9]+' | head -n 1 | cut -d= -f2 || true)"
                        if [[ -n "$pid" && "$pid" != "$main_pid" ]]; then
                            continue
                        fi
                    fi
                    probe_ok=1
                    break 2
                done
            done
            if (( probe_ok == 1 )); then
                if [[ -n "$main_pid" && "$main_pid" != '0' \
                    && -n "$last_pid" && "$main_pid" != "$last_pid" ]]; then
                    consecutive=0
                fi
                last_pid="$main_pid"
                consecutive=$((consecutive + 1))
                if (( consecutive >= 3 )); then
                    answered=1
                    break
                fi
                sleep 1
                continue
            fi
            consecutive=0; last_pid=""
        else
            consecutive=0; last_pid=""
            if (( inactive_since == 0 )); then
                inactive_since="$(date +%s)"
            elif (( $(date +%s) - inactive_since >= 30 )); then
                break
            fi
        fi
        if systemctl is-failed --quiet "$SERVICE" 2>/dev/null; then
            break
        fi
        (( $(date +%s) >= HEALTH_DEADLINE )) && break
        sleep 2
    done
    (( answered == 1 )) || die 'New service did not pass identity health (unit active + version endpoint + listener owner) within the health deadline.'
fi
CHANGED=0
rm -f -- "$ROLLBACK_JOURNAL"
# Prune old update backups, keep current + 2 newest; never follow
# a planted symlink out of the backup directory.
ls -1dt "$BACKUP_DIR"/whiteprivatedns-update-*.tar.gz 2>/dev/null \
    | grep -vxF "$BACKUP_ARCHIVE" | tail -n +3 \
    | while IFS= read -r old_backup; do
        case "$old_backup" in
            *"/../"*|*"/..") : ;;
            "$BACKUP_DIR"/whiteprivatedns-update-*.tar.gz)
                rm -f -- "$old_backup" ;;
        esac
      done || true
info "Updated WhitePrivateDns to $REF. Configuration, database, key, and certificates were kept in place."
if (( WAS_ACTIVE == 0 )); then info 'Service was inactive at update time and remains inactive.'; fi
info "Retain this backup until you have verified the dashboard: $BACKUP_ARCHIVE"
