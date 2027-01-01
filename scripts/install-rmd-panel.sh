#!/usr/bin/env bash
# ==============================================================================
# RMD PANEL — نصب یک‌خطی پنل واحد روی اوبونتو/دبیان
#
# RMD PANEL یک پنل واحد اوپن‌سورس (AGPL-3.0) یکپارچه است:
# مدیر آن را روی سرور/هاست خودش نصب می‌کند و از همان‌جا کاربران،
# نماینده‌ها و نودها (نود مستر یا نود خود نماینده) و ربات‌های فروش
# اشتراک DNS و حساب نمایندگی را مدیریت می‌کند. هیچ کلید فعال‌سازی،
# قفل دامنه/IP یا پنل جداگانه‌ای وجود ندارد؛ نصب یعنی دانلود باینری
# انتشار عمومی، بررسی checksum و ساخت سرویس systemd.
#
# تنظیمات انتشار داخل اسکریپت ثبت شده‌اند: آدرس دانلود باینری از
# GitHub Releases و checksum اجباری جداگانه برای amd64/arm64. هیچ
# آرگومان یا متغیر محیطی منبع دانلود یا checksum را عوض نمی‌کند.
# (نام مالک مخزن در آدرس انتشار هنگام انتشار رسمی جایگزین می‌شود.)
#
# حداقل سرور پیشنهادی (پیشنهاد است، نه تضمین ظرفیت؛ ظرفیت به ترافیک بستگی دارد):
#   شروع و تست:        2 vCPU ، 2GB RAM ، 20GB SSD ، حداقل 1TB ترافیک ماهانه
#   فروش جدی:          4 vCPU ، 4 تا 8GB RAM ، 40 تا 80GB NVMe ، 4TB+ ترافیک ماهانه
#   هر دو: اوبونتو 20.04+ یا دبیان 11+ ، amd64/arm64 ، پورت شبکهٔ 1Gbps (اشتراکی هم کافی است)
#
# آپدیت با اجرای دوبارهٔ همین دستور انجام می‌شود و به هیچ فعال‌سازی‌ای
# وابسته نیست. قبل از جایگزینی باینری، از کانفیگ/داده بکاپ گرفته و
# نسخهٔ قبلی نگه داشته می‌شود؛ اگر نسخهٔ جدید بالا نیاید، نصب‌کننده
# خودش به نسخهٔ قبلی برمی‌گردد (rollback).
# انتقال به سرور جدید: اول بکاپ رمزگذاری‌شده بگیرید، روی سرور جدید
# همین نصب‌کننده را اجرا کنید و بکاپ را برگردانید؛ قفلی برای بازکردن
# وجود ندارد.
# ==============================================================================

set -Eeuo pipefail
umask 077

# ------------------------------------------------------------------------------
# تنظیمات انتشار نهایی.
# {arch} در آدرس با amd64 یا arm64 جایگزین می‌شود.
# ------------------------------------------------------------------------------
# RELEASE_TAG is pinned by the release workflow next to the
# checksums (round 13): the binary comes from the exact
# release this installer shipped in, never a moving
# "latest" that flipped mid-download. Empty in the source
# tree: resolve the latest tag once per attempt and retry
# the resolve+download consistently on mismatch.
RELEASE_TAG=""
# Stamped by the release workflow (round 58).
INSTALLER_VERSION="1.2.31"
RELEASE_URL="https://github.com/RMDxRambod/RMD-Panel/releases/latest/download/rmd-panel-linux-{arch}"
RELEASE_SHA256_AMD64="d821254b622d7a2894d4cd87f697f0e677164b092de1b5740b07e86148b0eb40"
RELEASE_SHA256_ARM64="f14f9bb0e29fc892058249f5e8fb02b00cd1a433262240175bd86244f23ff43a"

INSTALL_DIR="/opt/rmd-panel"
ENV_DIR="/etc/rmd-panel"
ENV_FILE="${ENV_DIR}/rmd-panel.env"
SERVICE_NAME="rmd-panel"
SERVICE_USER="rmd-panel"
UNIT_FILE="/etc/systemd/system/${SERVICE_NAME}.service"
# یونیت قبلی برای rollback در پوشهٔ فقط‌روت env می‌ماند، نه در
# INSTALL_DIR: آن پوشه برای کاربر سرویس قابل‌نوشتن است و سرویس می‌توانست
# آنجا symlink بکارد تا cp روت روی data.db/config بنویسد، یا محتوای
# جعلی بگذارد تا rollback آن را به‌عنوان یونیت روت نصب کند.
PREV_UNIT_FILE="${ENV_DIR}/rmd-panel.unit.prev"
# Root-owned pin of the .prev snapshot (round 11): sha256 +
# version recorded by root when the snapshot is taken. The
# .update-state.json checksum lives in the service-writable
# install dir, so a compromised daemon could forge both .prev
# and its checksum and get root to execute/install it.
PREV_PIN_FILE="${ENV_DIR}/rmd-panel.prev.pin"
# Root-owned resolver marker (round 11): the legacy marker in
# INSTALL_DIR was service-writable, so uninstall restored a
# service-forged resolv.conf/symlink/absent.
RESOLV_MARKER_FILE="${ENV_DIR}/.resolv-backup"
# Root update helper (in-panel update/rollback for the non-root
# daemon): root-owned script + systemd path/service units. The
# daemon only drops a validated-tag request file in INSTALL_DIR;
# the helper downloads and checksum-verifies the official
# installer for that tag and runs it as root.
UPDATE_HELPER_FILE="${ENV_DIR}/apply-update.sh"
UPDATE_PATH_UNIT_FILE="/etc/systemd/system/rmd-panel-update.path"
UPDATE_SERVICE_UNIT_FILE="/etc/systemd/system/rmd-panel-update.service"
UPDATE_REQUEST_FILE="${INSTALL_DIR}/.update-request.json"
# Fresh-install incomplete marker (root-only ENV_DIR): written
# before the first config/data creation of a fresh install and
# removed once health checks pass, so even SIGKILL/power loss
# mid-install leaves a rerun able to clean exactly the files
# that attempt created instead of hitting the data guard.
FRESH_MARKER="${ENV_DIR}/.fresh-install-incomplete"
HAD_UPDATE_UNITS=0
# وضعیت گواهی IP را خود باینری اینجا می‌نویسد (قرارداد ثابت با باینری):
# ip, state (valid|pending|failed|disabled), https, not_after,
# last_attempt_at, last_error_fa, next_retry_at. گواهی کنارش <IP>.crt است.
# Round 13: ONE ACME directory for the panel install --
# <install>/certs/acme, derived by the daemon from its
# config path and inside the unit's ReadWritePaths. The
# old legacy /opt/whiteprivatedns path meant a panel-only
# install wrote status where nobody looked, and a leftover
# legacy dir made the daemon write outside its sandbox.
IP_CERT_STATUS_FILE="${INSTALL_DIR}/certs/acme/ip-cert-status.json"
IP_CERT_FOUND=0
IP_CERT_IP=""
IP_CERT_STATE=""
IP_CERT_HTTPS="false"
IP_CERT_NOT_AFTER=""
IP_CERT_ERROR_FA=""
IP_CERT_NEXT_RETRY=""

# ورودی‌ها: آرگومان بر متغیر محیطی اولویت دارد. فقط همین سه ورودی وجود
# دارد؛ منبع دانلود/checksum هیچ overrideای ندارد.
DOMAIN="${RMD_DOMAIN:-}"
IP_MODE="${RMD_IP:-0}"
ADMIN_EMAIL="${RMD_ADMIN_EMAIL:-}"
DRY_RUN="${RMD_DRY_RUN:-0}"
SHOW_INFO=0
WITH_NODE="${RMD_WITH_NODE:-0}"
WITH_NODE_GIVEN=0
[ -n "${RMD_WITH_NODE:-}" ] && WITH_NODE_GIVEN=1
RELEASE_SHA256=""

TMP_BIN=""
BACKUP_DIR=""
EXPLICIT_IP=0
LEGACY_TLS_RESCUE=0
EXISTING_IP_MODE=""
[ "${IP_MODE}" = "1" ] && EXPLICIT_IP=1
GENERATED_ADMIN_PASSWORD=""
PANEL_PORT=""
FRESH_INSTALL=0

# ------------------------------------------------------------------------------
# پیام‌ها (فارسی و قابل فهم)
# ------------------------------------------------------------------------------
info()  { printf '\033[0;36m%s\033[0m\n' "$*"; }
ok()    { printf '\033[0;32m✓ %s\033[0m\n' "$*"; }
warn()  { printf '\033[1;33m⚠ %s\033[0m\n' "$*" >&2; }
die()   { printf '\033[0;31m✕ خطا: %s\033[0m\n' "$*" >&2; exit 1; }
# enable_or_warn: a failed enable means the service runs now but
# will NOT come back after reboot — never swallow that silently.
enable_or_warn() {
    if ! systemctl enable "$1" >/dev/null 2>&1; then
        warn "فعال‌سازی خودکار سرویس $1 برای بوت ناموفق بود؛ سرویس الان ممکن است بالا بیاید ولی بعد از ری‌بوت بالا نمی‌آید. دستی اجرا کنید: systemctl enable $1"
    fi
}

cleanup() {
    local rc=$?
    trap - EXIT INT TERM ERR
    if [ "${rc}" -ne 0 ] && declare -F run_txn_rollback >/dev/null; then
        run_txn_rollback
    fi
    # The operation guard is acquired BEFORE the early validation
    # (OS/arch/dependencies/domain/download), long before arm_txn:
    # an early failure used to leave it behind for the whole
    # 80-minute operation window, blocking every in-panel update
    # even though nothing was changed. The operation is over on
    # every exit path, so lift exactly the guard record this run
    # snapshotted (compare-delete: a newer operation's guard has
    # different bytes and survives). No-op when disarm/rollback
    # already lifted it or this run never acquired one.
    if declare -F clear_operation_guard_if_unchanged >/dev/null; then
        clear_operation_guard_if_unchanged
    fi
    if [ -n "${TMP_BIN}" ] && [ -f "${TMP_BIN}" ]; then
        rm -f "${TMP_BIN}"
    fi
    exit "${rc}"
}
trap cleanup EXIT

# Transaction rollback: after the old service is stopped for update,
# an interrupt or unexpected error must not leave the panel stopped
# or half-updated. Explicit failure branches roll back and disarm.
TXN_ARMED=0
TXN_WAS_ACTIVE=0
TXN_BINARY_REPLACED=0
EXPECTED_PANEL_VERSION=""
# fsync a file or directory (python3 when present, else GNU
# sync on the path): rename durability needs file fsync BEFORE
# the rename and directory fsync after it, or a power cut can
# resurrect a truncated binary/unit under the canonical name.
fsync_path() { # fsync_path <path>
    if command -v python3 >/dev/null 2>&1; then
        python3 -c 'import os,sys
fd=os.open(sys.argv[1], os.O_RDONLY)
try: os.fsync(fd)
finally: os.close(fd)' "$1" 2>/dev/null && return 0
    fi
    sync "$1" 2>/dev/null || true
}
# atomic_replace <tmp> <dest>: fsync tmp, rename, fsync dest dir.
atomic_replace() {
    fsync_path "$1"
    mv -f "$1" "$2" || return 1
    fsync_path "$(dirname "$2")"
}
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
# Safe writes into the service-writable INSTALL_DIR (round 9):
# the daemon user can plant symlinks at predictable names
# (.rmd-panel.prev.new, default-node.desired, .resolv-backup,
# .update-state.json.tmp-<pid>) and a root redirect/cp/chmod
# through one writes/chowns whatever it points at (config,
# data.db, master.key, ...). Every such write therefore goes
# to an mktemp file (O_EXCL, unpredictable name, same dir) and
# is renamed over the destination: rename replaces the link
# itself, never its target. chmod/chown happen on the temp
# file before the rename, never on the destination path.
safe_write() { # safe_write <dest> <mode> [owner] ; content on stdin
    local dest="$1" mode="$2" owner="${3:-}" tmp
    tmp="$(mktemp "$(dirname "${dest}")/.safe-write.XXXXXX")" || return 1
    if ! cat > "${tmp}"; then rm -f "${tmp}"; return 1; fi
    chmod "${mode}" "${tmp}" || { rm -f "${tmp}"; return 1; }
    if [ -n "${owner}" ]; then
        chown "${owner}" "${tmp}" 2>/dev/null || true
    fi
    atomic_replace "${tmp}" "${dest}"
}
safe_copy() { # safe_copy <src> <dest> <mode> [owner]
    local src="$1" dest="$2" mode="$3" owner="${4:-}" tmp
    [ -f "${src}" ] && [ ! -L "${src}" ] || return 1
    tmp="$(mktemp "$(dirname "${dest}")/.safe-copy.XXXXXX")" || return 1
    if ! cp -f "${src}" "${tmp}" || ! cmp -s "${src}" "${tmp}"; then
        rm -f "${tmp}"; return 1
    fi
    chmod "${mode}" "${tmp}" || { rm -f "${tmp}"; return 1; }
    if [ -n "${owner}" ]; then
        chown "${owner}" "${tmp}" 2>/dev/null || true
    fi
    atomic_replace "${tmp}" "${dest}"
}
# The backups directory itself must be a real directory inside
# the install (round 9): a planted backups symlink redirected
# the pre-update backup (config/db/key) outside the install
# and the prune rm -rf then recursed outside it.
require_real_backups_dir() {
    if [ -L "${INSTALL_DIR}/backups" ] \
        || { [ -e "${INSTALL_DIR}/backups" ] \
             && [ ! -d "${INSTALL_DIR}/backups" ]; }; then
        die "پوشهٔ بکاپ پنل (${INSTALL_DIR}/backups) symlink یا فایل است و استفاده نمی‌شود؛ چیزی تغییر نکرد. آن را دستی بررسی و حذف کنید و دوباره اجرا کنید."
    fi
}
# Operation guard ownership (round 11): the shell side used
# to rm .update-operation.json unconditionally, deleting a
# NEW operation's guard if the daemon started one during the
# install, and manual installs never created a guard at all,
# so the daemon could start an update mid-install. Now the
# installer snapshots the guard it found (helper-launched:
# that operation's guard; manual with a pending request: the
# superseded one) or creates its own, and only ever removes
# the exact bytes it snapshotted -- a guard created/replaced
# meanwhile has different bytes and survives.
OPERATION_GUARD_SNAPSHOT=""
OPERATION_GUARD_ID=""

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
OPERATION_GUARD_ACQUIRED=0
# with_operation_guard_lock <fn>: run fn under the SAME
# flock the Go daemon takes for guard check/create/
# compare-delete (INSTALL_DIR/.update-operation.lock,
# round 13). The shell compare-delete used to race the
# daemon's acquire: read snapshot, daemon replaces guard,
# shell deletes the NEW guard.
with_operation_guard_lock() {
    if [ -d "${INSTALL_DIR}" ]; then
        # Round 15: no unlocked fallback. The guard lock file
        # lives in the service-writable install dir, so it is
        # opened without following a symlink and must be a
        # regular file (owner may be the service user).
        command -v flock >/dev/null 2>&1 || return 1
        (
            secure_lock_open 8 "${INSTALL_DIR}/.update-operation.lock" any || exit 1
            flock -w 30 8 || exit 1
            "$@"
        )
    else
        "$@"
    fi
}
# Guard field extraction (round 48): the guard record carries
# id/phase/updated_at/heartbeat so the panel can show WHAT is
# running. Identity is the id: heartbeat rewrites change the
# bytes, so the old exact-bytes compare-delete would strand
# the guard after the first heartbeat. Legacy records without
# an id keep exact-bytes compare and get no heartbeat rewrite
# (a legacy helper's snapshot must keep matching).
operation_guard_field() { # <json> <field>
    printf '%s' "$1" | sed -n "s/.*\"$2\"[[:space:]]*:[[:space:]]*\"\([A-Za-z0-9._-]*\)\".*/\1/p" | head -n 1
}
operation_guard_num() { # <json> <field>
    printf '%s' "$1" | sed -n "s/.*\"$2\"[[:space:]]*:[[:space:]]*\([0-9][0-9]*\).*/\1/p" | head -n 1
}
_clear_operation_guard_locked() {
    local current=""
    if [ -f "${INSTALL_DIR}/.update-operation.json" ] \
        && [ ! -L "${INSTALL_DIR}/.update-operation.json" ]; then
        current="$(cat "${INSTALL_DIR}/.update-operation.json" 2>/dev/null || true)"
    fi
    if [ -n "${OPERATION_GUARD_ID}" ]; then
        if [ "$(operation_guard_field "${current}" id)" = "${OPERATION_GUARD_ID}" ]; then
            rm -f "${INSTALL_DIR}/.update-operation.json" 2>/dev/null || true
        fi
    elif [ "${current}" = "${OPERATION_GUARD_SNAPSHOT}" ]; then
        rm -f "${INSTALL_DIR}/.update-operation.json" 2>/dev/null || true
    fi
}
clear_operation_guard_if_unchanged() {
    [ -n "${OPERATION_GUARD_SNAPSHOT}" ] || return 0
    with_operation_guard_lock _clear_operation_guard_locked || true
    OPERATION_GUARD_SNAPSHOT=""
    OPERATION_GUARD_ID=""
}
# update_operation_guard_phase <phase>: heartbeat touch under
# the guard flock, only for the exact operation id this run
# snapshotted/created. Best-effort: never fails the install,
# never rewrites a successor's or a legacy record.
_touch_operation_guard_locked() {
    local phase="$1" guard="${INSTALL_DIR}/.update-operation.json"
    local current id action tag started tmp
    [ -f "${guard}" ] && [ ! -L "${guard}" ] || return 0
    current="$(cat "${guard}" 2>/dev/null || true)"
    id="$(operation_guard_field "${current}" id)"
    [ -n "${id}" ] && [ "${id}" = "${OPERATION_GUARD_ID}" ] || return 0
    action="$(operation_guard_field "${current}" action)"
    case "${action}" in update|rollback|installer|snapshot) : ;; *) return 0 ;; esac
    tag="$(operation_guard_field "${current}" tag)"
    case "${tag}" in *[!A-Za-z0-9.-]*) tag="" ;; esac
    started="$(operation_guard_num "${current}" started_at)"
    case "${started}" in ''|*[!0-9]*) started="$(date +%s)" ;; esac
    tmp="$(mktemp "${INSTALL_DIR}/.update-operation.XXXXXX" 2>/dev/null || true)"
    [ -n "${tmp}" ] || return 0
    if printf '{"id":"%s","action":"%s","tag":"%s","phase":"%s","started_at":%s,"updated_at":%s,"heartbeat":true,"pid":%s}\n' \
        "${id}" "${action}" "${tag}" "${phase}" "${started}" \
        "$(date +%s)" "$$" > "${tmp}"; then
        chmod 0644 "${tmp}" 2>/dev/null || true
        atomic_replace "${tmp}" "${guard}" 2>/dev/null || rm -f "${tmp}"
    else
        rm -f "${tmp}"
    fi
    return 0
}
update_operation_guard_phase() {
    [ -n "${OPERATION_GUARD_ID}" ] || return 0
    case "$1" in *[!a-z-]*) return 0 ;; esac
    with_operation_guard_lock _touch_operation_guard_locked "$1" || true
    return 0
}
acquire_shell_operation_guard() {
    [ "${OPERATION_GUARD_ACQUIRED}" = "1" ] && return 0
    [ -d "${INSTALL_DIR}" ] || return 0
    # Snapshot-or-create under the shared guard flock so a
    # daemon acquire cannot interleave (round 13). The
    # snapshot travels back via a temp file because the
    # locked section runs in a subshell.
    # Round 16: fail closed. A failed guard lock (flock timeout,
    # unsafe lock file, no snapshot temp) used to be swallowed
    # with `|| true` and the installer continued WITHOUT the
    # guard -- the daemon could then start its own update
    # mid-install. No guard, no install.
    local _snap_file
    _snap_file="$(mktemp "${TMPDIR:-/tmp}/rmd-guard-snap.XXXXXX" 2>/dev/null || true)"
    if [ -z "${_snap_file}" ]; then
        return 1
    fi
    OPERATION_GUARD_SNAP_FILE="${_snap_file}"
    if ! with_operation_guard_lock _acquire_shell_operation_guard_locked; then
        rm -f "${_snap_file}"
        OPERATION_GUARD_SNAP_FILE=""
        return 1
    fi
    OPERATION_GUARD_SNAPSHOT="$(cat "${_snap_file}" 2>/dev/null || true)"
    OPERATION_GUARD_ID="$(operation_guard_field "${OPERATION_GUARD_SNAPSHOT}" id)"
    rm -f "${_snap_file}"
    OPERATION_GUARD_SNAP_FILE=""
    if [ -z "${OPERATION_GUARD_SNAPSHOT}" ]; then
        return 1
    fi
    OPERATION_GUARD_ACQUIRED=1
    return 0
}
_acquire_shell_operation_guard_locked() {
    local guard="${INSTALL_DIR}/.update-operation.json"
    if [ -L "${guard}" ]; then
        rm -f "${guard}" 2>/dev/null || true
    fi
    if [ -f "${guard}" ] && [ -s "${guard}" ]; then
        OPERATION_GUARD_SNAPSHOT="$(cat "${guard}" 2>/dev/null || true)"
        [ -n "${OPERATION_GUARD_SNAPSHOT}" ] || return 1
        [ -n "${OPERATION_GUARD_SNAP_FILE:-}" ] \
            && printf '%s' "${OPERATION_GUARD_SNAPSHOT}" > "${OPERATION_GUARD_SNAP_FILE}"
        return 0
    fi
    # An empty guard is a torn write: replace it with ours under
    # the lock instead of snapshotting emptiness (compare-delete
    # of an empty snapshot would match a later empty/new guard).
    rm -f "${guard}" 2>/dev/null || true
    local content _guard_id _now
    _guard_id="$(random_hex 8 2>/dev/null || true)"
    case "${_guard_id}" in ''|*[!A-Za-z0-9-]*) _guard_id="$(date +%s)-$$" ;; esac
    _now="$(date +%s)"
    content="$(printf '{"id":"%s","action":"installer","tag":"","phase":"downloading","started_at":%s,"updated_at":%s,"heartbeat":true,"pid":%s}' \
        "${_guard_id}" "${_now}" "${_now}" "$$")"
    # O_EXCL via noclobber: never write through a planted link.
    if ( set -C; printf '%s\n' "${content}" > "${guard}" ) 2>/dev/null; then
        chmod 0644 "${guard}" 2>/dev/null || true
        OPERATION_GUARD_SNAPSHOT="$(cat "${guard}" 2>/dev/null || true)"
    elif [ -f "${guard}" ] && [ ! -L "${guard}" ]; then
        OPERATION_GUARD_SNAPSHOT="$(cat "${guard}" 2>/dev/null || true)"
    fi
    [ -n "${OPERATION_GUARD_SNAPSHOT}" ] || return 1
    [ -n "${OPERATION_GUARD_SNAP_FILE:-}" ] \
        && printf '%s' "${OPERATION_GUARD_SNAPSHOT}" > "${OPERATION_GUARD_SNAP_FILE}"
    return 0
}
arm_txn() {
    update_operation_guard_phase installing
    acquire_shell_operation_guard \
        || die "قفل عملیات آپدیت پنل گرفته نشد (operation guard)؛ نصب بدون guard ادامه پیدا نمی‌کند و چیزی تغییر نکرد. چند دقیقه صبر کنید و دوباره اجرا کنید."
    update_operation_guard_phase installing
    TXN_ARMED=1
}
disarm_txn() {
    TXN_ARMED=0
    # Operation really ended (healthy new version or completed
    # rollback): lift exactly the guard this operation owned.
    clear_operation_guard_if_unchanged
}
# Remove exactly what a failed FRESH install created (data.db,
# master.key, certs, config, binary, unit, update units when they
# did not pre-exist) so a rerun starts clean instead of hitting
# the "config missing but data exists" guard. Files recorded as
# pre-existing in the fresh marker are kept.
# sweep_stale_panel_temps (round 17): power loss / SIGKILL
# orphans the installer's temp files, rescue snapshots and
# pre-update backups; nothing ever collected them, so they
# accumulated (and rescue sets hold copies of config/data).
# Runs ONLY under the install lock this process acquired
# itself (never when RMD_PANEL_LOCK_HELD=1: the helper may be
# running this very script from its /tmp work dir), so no live
# operation can own what is swept. Symlinks are unlinked,
# never followed. Rescue snapshots are recovery data: the
# newest is always kept and reported, older ones go after
# 7 days. Pre-update backups: newest 3 plus the one the
# update state references are kept.
sweep_stale_panel_temps() {
    local stale
    for stale in "${INSTALL_DIR}"/.safe-write.* \
            "${INSTALL_DIR}"/.safe-copy.* \
            "${INSTALL_DIR}"/.rollback.* \
            "${INSTALL_DIR}"/.restore.* \
            "${INSTALL_DIR}/backups"/.copy.*; do
        [ -e "${stale}" ] || [ -L "${stale}" ] || continue
        if [ -L "${stale}" ] || [ -f "${stale}" ]; then
            rm -f "${stale}" 2>/dev/null || true
        elif [ -d "${stale}" ]; then
            rm -rf "${stale}" 2>/dev/null || true
        fi
    done
    # .update-state.XXXXXX temps only (the real state file is
    # .update-state.json and never matches the 6-char glob).
    for stale in "${INSTALL_DIR}"/.update-state.??????; do
        [ -e "${stale}" ] || [ -L "${stale}" ] || continue
        [ -L "${stale}" ] || [ -f "${stale}" ] \
            && rm -f "${stale}" 2>/dev/null || true
    done
    # Rescue snapshots in ENV_DIR.
    local rescue_newest=""
    # shellcheck disable=SC2012
    rescue_newest="$(ls -1dt "${ENV_DIR}"/.pre-rollback.* 2>/dev/null | head -n 1)"
    for stale in "${ENV_DIR}"/.pre-rollback.*; do
        [ -e "${stale}" ] || [ -L "${stale}" ] || continue
        if [ "${stale}" = "${rescue_newest}" ]; then
            warn "اسنپ‌شات نجات قبلی در ${stale} نگه داشته شد (جدیدترین ست بازیابی است)؛ اگر پنل سالم است می‌توانید دستی حذفش کنید."
            continue
        fi
        if [ -n "$(find "${stale}" -maxdepth 0 -mmin +10080 2>/dev/null)" ]; then
            if [ -L "${stale}" ]; then
                rm -f "${stale}" 2>/dev/null || true
            elif [ -d "${stale}" ]; then
                rm -rf "${stale}" 2>/dev/null || true
            fi
        fi
    done
    # Pre-update backups beyond newest 3 + state-referenced.
    if [ -d "${INSTALL_DIR}/backups" ] \
        && [ ! -L "${INSTALL_DIR}/backups" ]; then
        local referenced=""
        referenced="$(sed -n 's/.*"backup_dir":[[:space:]]*"\([^"]*\)".*/\1/p' \
            "${INSTALL_DIR}/.update-state.json" 2>/dev/null | head -n 1)"
        # shellcheck disable=SC2012
        ls -1dt "${INSTALL_DIR}/backups"/pre-update-* 2>/dev/null \
            | tail -n +4 \
            | while IFS= read -r stale; do
                case "${stale}" in
                    *"/../"*|*"/..") continue ;;
                    "${INSTALL_DIR}/backups/pre-update-"*) : ;;
                    *) continue ;;
                esac
                [ "${stale}" = "${referenced}" ] && continue
                if [ -L "${stale}" ]; then
                    rm -f "${stale}" 2>/dev/null || true
                elif [ -d "${stale}" ]; then
                    rm -rf "${stale}" 2>/dev/null || true
                fi
            done || true
    fi
    # Helper/installer /tmp work dirs older than an hour. This
    # process holds the install lock itself, so no helper is
    # running from one of them right now.
    for stale in /tmp/rmd-panel-update.* /tmp/rmd-panel-bin.* \
            /tmp/rmd-version.* /tmp/rmd-guard-snap.*; do
        [ -e "${stale}" ] || [ -L "${stale}" ] || continue
        [ -n "$(find "${stale}" -maxdepth 0 -mmin +60 2>/dev/null)" ] \
            || continue
        if [ -L "${stale}" ] || [ -f "${stale}" ]; then
            rm -f "${stale}" 2>/dev/null || true
        elif [ -d "${stale}" ]; then
            rm -rf "${stale}" 2>/dev/null || true
        fi
    done
}
cleanup_fresh_install() {
    stop_verified "${SERVICE_NAME}" || true
    systemctl disable "${SERVICE_NAME}" >/dev/null 2>&1 || true
    systemctl stop rmd-panel-update.path >/dev/null 2>&1 || true
    rm -f "${UNIT_FILE}" "${INSTALL_DIR}/rmd-panel" \
          "${INSTALL_DIR}/rmd-panel.prev" \
          "${INSTALL_DIR}/default-node.desired" \
          "${INSTALL_DIR}/tls-mode.desired" \
          "${INSTALL_DIR}/tls-mode.current" \
          "${UPDATE_REQUEST_FILE}"
    clear_operation_guard_if_unchanged
    if [ "${HAD_UPDATE_UNITS:-0}" != "1" ]; then
        systemctl disable rmd-panel-update.path \
            rmd-panel-update.service >/dev/null 2>&1 || true
        rm -f "${UPDATE_PATH_UNIT_FILE}" \
              "${UPDATE_SERVICE_UNIT_FILE}" "${UPDATE_HELPER_FILE}"
    fi
    local name pre
    for name in config.json data.db data.db-wal data.db-shm \
                master.key .update-state.json version.json admin-path.txt \
                certs/cert.pem certs/key.pem; do
        pre=0
        if [ -f "${FRESH_MARKER}" ]; then
            pre="$(sed -n "s|^pre:${name}=||p" "${FRESH_MARKER}" \
                | head -n 1)"
        fi
        [ "${pre}" = "1" ] || rm -f "${INSTALL_DIR}/${name}"
    done
    rm -f "${FRESH_MARKER}"
    systemctl daemon-reload >/dev/null 2>&1 || true
}
run_txn_rollback() {
    [ "${TXN_ARMED}" = "1" ] || return 0
    TXN_ARMED=0
    update_operation_guard_phase rolling-back
    [ "${BASHPID:-$$}" = "$$" ] || return 0
    warn "عملیات قطع شد؛ برگشت خودکار به نسخهٔ قبلی پنل…"
    if [ "${TXN_BINARY_REPLACED:-0}" = "1" ] \
        && [ -f "${INSTALL_DIR}/rmd-panel.prev" ] \
        && [ ! -L "${INSTALL_DIR}/rmd-panel.prev" ]; then
        # New binary already replaced the old: full rollback.
        rollback_previous_panel || true
    elif [ "${FRESH_INSTALL:-0}" = "1" ] && [ -f "${FRESH_MARKER}" ]; then
        cleanup_fresh_install
    elif [ "${TXN_WAS_ACTIVE}" = "1" ]; then
        # Interrupted before replacement (e.g. right after the
        # stop): the current binary is still the old one —
        # restart it. Rolling back to a stale .prev from an
        # earlier update would downgrade a healthy panel.
        systemctl restart "${SERVICE_NAME}" >/dev/null 2>&1 || true
    fi
    clear_operation_guard_if_unchanged
}
on_txn_signal() {
    local rc="$1"
    trap - INT TERM ERR
    run_txn_rollback
    exit "${rc}"
}
trap 'on_txn_signal 130' INT
trap 'on_txn_signal 143' TERM
on_unexpected_error() {
    local rc=$?
    trap - ERR INT TERM
    run_txn_rollback
    printf '✕ خطا: نصب‌کنندهٔ پنل در مرحله‌ای پیش‌بینی‌نشده متوقف شد (کد خروج %s، خط %s).\n' \
        "${rc}" "${BASH_LINENO[0]:-نامشخص}" >&2
    exit "${rc}"
}
trap on_unexpected_error ERR

stop_verified() { # stop_verified <unit>
    systemctl stop "$1" >/dev/null 2>&1 || true
    local attempt=0 state
    while [ "${attempt}" -lt 15 ]; do
        state="$(systemctl is-active "$1" 2>/dev/null || true)"
        case "${state}" in
            inactive|failed|unknown|"") return 0 ;;
        esac
        attempt=$((attempt + 1))
        sleep 1
    done
    return 1
}

usage() {
    cat <<'EOF'
RMD PANEL — نصب‌کنندهٔ پنل واحد (اوبونتو/دبیان، با دسترسی root)

استفاده:
  sudo bash install-rmd-panel.sh [گزینه‌ها]

گزینه‌ها:
  --domain <دامنهٔ واقعی شما>  نصب با دامنه و HTTPS. قبل از نصب: رکورد A دامنه
                          را به IP همین سرور وصل کنید و پورت ۸۰ را باز بگذارید
                          تا گواهی صادر شود. دامنهٔ مثالی (example.com و مشابه)
                          قبول نمی‌شود؛ دامنهٔ واقعی خودتان را جایگزین کنید.
  --ip                    نصب روی IP سرور بدون دامنه: پنل خودش برای IP عمومی
                          سرور از Let's Encrypt گواهی کوتاه‌عمر (اعتبار حدود
                          ۶ روز، تمدید خودکار) می‌گیرد و روی
                          https://<IP-سرور>:<پورت-پنل> بالا می‌آید؛ پورت 80
                          باید از اینترنت باز باشد. اگر صدور نشد، پنل موقت با
                          HTTP می‌ماند و خودش دوره‌ای دوباره تلاش می‌کند.
                          محدودیت تلگرام: وبهوک فقط پورت‌های 443/80/88/8443
                          را قبول می‌کند؛ اگر پورت پنل یکی از این‌ها نیست
                          وبهوک روی IP وصل نمی‌شود و دامنه یا پورت 8443 لازم
                          است. مینی‌اپ روی https://IP ممکن است توسط تلگرام
                          رد شود و دامنه مطمئن‌تر است؛ بعداً با اجرای دوباره
                          با --domain دامنه وصل می‌شود.
  --with-node             پنل+نود روی همین سرور: نود پیش‌فرض داخلی پنل
                          غیرفعال می‌شود تا نود جدا مالک 53/80/443 شود؛
                          بعد نصب‌کننده نود را روی همین IP بزنید. بدون این
                          گزینه نود پیش‌فرض داخلی فعال است و DNS کاربر
                          همین IP سرور است. نود پیش‌فرض در قسمت «نودها»ی
                          پنل دیده می‌شود، قابل حذف نیست ولی هر وقت
                          خواستید از همان‌جا فعال/غیرفعالش می‌کنید؛ آپدیت
                          بدون این گزینه وضعیت فعلی‌اش را عوض نمی‌کند.
  --email <ایمیل>         ایمیل اختیاری برای گواهی Let's Encrypt
  --dry-run               فقط بررسی کن (سیستم، دامنه و آماده‌بودن نسخهٔ
                          انتشار)؛ چیزی دانلود یا نصب نمی‌شود
  --show-info             فقط اطلاعات ورود پنل نصب‌شده را دوباره نشان بده:
                          آدرس کامل، نام کاربری و رمز ثبت‌شده در کانفیگ
  -h, --help              همین راهنما

متغیرهای محیطی معادل: RMD_DOMAIN, RMD_IP=1, RMD_ADMIN_EMAIL, RMD_DRY_RUN
بدون --domain و --ip، نصب‌کننده می‌پرسد؛ خالی‌گذاشتن دامنه یعنی نصب روی IP.

RMD PANEL اوپن‌سورس است (AGPL-3.0): هیچ کلید فعال‌سازی، قفل دامنه/IP
یا پنل جداگانه‌ای وجود ندارد. مدیر پنل را روی سرور خودش نصب می‌کند و
کاربران، نماینده‌ها، نودها و ربات‌های فروش را از همان پنل مدیریت
می‌کند. رمز سرور را برای کسی نفرستید.

حداقل سرور پیشنهادی:
  شروع و تست:  2 vCPU ، 2GB RAM ، 20GB SSD ، حداقل 1TB ترافیک ماهانه
  فروش جدی:    4 vCPU ، 4 تا 8GB RAM ، 40 تا 80GB NVMe ، 4TB+ ترافیک ماهانه
  اوبونتو 20.04+ یا دبیان 11+ ، amd64/arm64 ، رکورد A دامنه به IP همین سرور،
  پورت‌های 53, 80, 443, 853, 8443 و پورت پنل باز باشند.

آپدیت و برگشت (rollback):
  اجرای دوبارهٔ همین دستور آپدیت درجا است؛ کانفیگ و داده حفظ می‌شود.
  قبل از آپدیت از کانفیگ/داده در /opt/rmd-panel/backups/ بکاپ گرفته می‌شود و
  باینری قبلی در /opt/rmd-panel/rmd-panel.prev می‌ماند. اگر نسخهٔ جدید بالا
  نیاید، نصب‌کننده خودش به نسخهٔ قبلی برمی‌گردد. برگشت دستی:
    sudo systemctl stop rmd-panel
    sudo cp /opt/rmd-panel/rmd-panel.prev /opt/rmd-panel/rmd-panel
    sudo systemctl start rmd-panel

انتقال به سرور جدید و بکاپ:
  اول بکاپ رمزگذاری‌شده بگیرید و رمز/کلید بکاپ را جدا از خود فایل نگه
  دارید؛ بکاپ رمزنشده را در تلگرام/ایمیل نفرستید. بعد روی سرور جدید
  همین نصب‌کننده را اجرا و بکاپ را برگردانید؛ قفلی برای بازکردن وجود
  ندارد و تأیید کسی لازم نیست.
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --domain)       [ $# -ge 2 ] || die "برای --domain مقدار بدهید."; DOMAIN="$2"; shift 2 ;;
        --ip)           IP_MODE=1; EXPLICIT_IP=1; shift ;;
        --with-node)    WITH_NODE=1; WITH_NODE_GIVEN=1; shift ;;
        --without-node) WITH_NODE=0; WITH_NODE_GIVEN=1; shift ;;
        --email)        [ $# -ge 2 ] || die "برای --email مقدار بدهید."; ADMIN_EMAIL="$2"; shift 2 ;;
        --dry-run)      DRY_RUN=1; shift ;;
        --show-info)    SHOW_INFO=1; shift ;;
        -h|--help)      usage; exit 0 ;;
        *)              die "گزینهٔ ناشناخته: $1 (راهنما: --help)" ;;
    esac
done

# ------------------------------------------------------------------------------
# پرسش از کاربر؛ حتی وقتی اسکریپت با curl | bash اجرا می‌شود از /dev/tty می‌خواند.
# ------------------------------------------------------------------------------
ask() { # ask <پیام> <مخفی:0/1> -> مقدار در ASK_VALUE
    local prompt="$1" secret="${2:-0}"
    ASK_VALUE=""
    if [ -r /dev/tty ] && [ -w /dev/tty ]; then
        printf '%s' "${prompt}" >/dev/tty
        if [ "${secret}" = "1" ]; then
            IFS= read -r -s ASK_VALUE </dev/tty || ASK_VALUE=""
            printf '\n' >/dev/tty
        else
            IFS= read -r ASK_VALUE </dev/tty || ASK_VALUE=""
        fi
    elif [ -t 0 ]; then
        printf '%s' "${prompt}" >&2
        if [ "${secret}" = "1" ]; then
            IFS= read -r -s ASK_VALUE || ASK_VALUE=""
            printf '\n' >&2
        else
            IFS= read -r ASK_VALUE || ASK_VALUE=""
        fi
    fi
}

valid_domain() {
    case "$1" in
        ""|.*|*.|*..*|-*|*[!a-z0-9.-]*) return 1 ;;
        *.*) return 0 ;;
        *) return 1 ;;
    esac
}

example_domain() {
    case "$1" in
        example.*|*.example.*|*.example|*example.com*|*example.net*|*example.org*|        yourdomain*|*.yourdomain*|your-domain*|*.your-domain*|mydomain*|*.mydomain*|        placeholder*|*.placeholder*|localhost|*.localhost|*.local|*.test|*.invalid)
            return 0 ;;
        *) return 1 ;;
    esac
}

is_ipv4() {
    case "$1" in
        *[!0-9.]*) return 1 ;;
    esac
    local IFS=. part count=0
    for part in $1; do
        count=$((count + 1))
        [ -n "${part}" ] && [ "${part}" -le 255 ] 2>/dev/null || return 1
    done
    [ "${count}" -eq 4 ]
}

random_hex() { # random_hex <بایت>
    if command -v openssl >/dev/null 2>&1; then
        openssl rand -hex "$1"
    else
        od -An -N"$1" -tx1 /dev/urandom | tr -d ' \n'
    fi
}


config_string() { # config_string <key> -> first JSON string value in config.json
    [ -f "${INSTALL_DIR}/config.json" ] || return 0
    sed -n "s/.*\"$1\":[[:space:]]*\"\([^\"]*\)\".*/\1/p" \
        "${INSTALL_DIR}/config.json" | head -n 1
}

detect_public_ip() {
    local ip=""
    ip="$(curl -fsS --connect-timeout 3 --max-time 5 https://api.ipify.org 2>/dev/null | tr -d '[:space:]' || true)"
    if ! is_ipv4 "${ip:-}"; then
        ip="$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -n 1)"
    fi
    if ! is_ipv4 "${ip:-}"; then
        ip="$(hostname -I 2>/dev/null | awk '{print $1}')"
    fi
    if is_ipv4 "${ip:-}"; then
        printf '%s' "${ip}"
    fi
}

# خواندن وضعیت گواهی IP از فایلی که باینری می‌نویسد. نتیجه در متغیرهای
# IP_CERT_* می‌نشیند؛ نبودن/خراب‌بودن فایل خطای نصب نیست (پنل با HTTP
# بالا است و صدور خودکار ادامه دارد) و فقط IP_CERT_FOUND=0 می‌شود.
# متن خطای فارسی باینری قبل از چاپ از نویسه‌های کنترلی پاک و کوتاه
# می‌شود تا چیزی از فایل وضعیت ترمینال را به‌هم نریزد.
load_ip_cert_status() {
    IP_CERT_FOUND=0
    IP_CERT_IP=""
    IP_CERT_STATE=""
    IP_CERT_HTTPS="false"
    IP_CERT_NOT_AFTER=""
    IP_CERT_ERROR_FA=""
    IP_CERT_NEXT_RETRY=""
    [ -f "${IP_CERT_STATUS_FILE}" ] || return 1
    local parsed=""
    if command -v python3 >/dev/null 2>&1; then
        parsed="$(python3 - "${IP_CERT_STATUS_FILE}" <<'PYEOF'
import json, sys
try:
    with open(sys.argv[1], encoding="utf-8") as fh:
        data = json.load(fh)
except Exception:
    raise SystemExit(1)
if not isinstance(data, dict):
    raise SystemExit(1)
def clean(value, limit=300):
    text = str(value or "")
    text = "".join(ch for ch in text
                   if ch >= " " and ch != "\x7f")
    return text.strip()[:limit]
state = clean(data.get("state"), 32)
if state not in ("valid", "pending", "failed", "disabled"):
    state = ""
print("\x1f".join([
    clean(data.get("ip"), 64),
    state,
    "true" if data.get("https") is True else "false",
    clean(data.get("not_after"), 64),
    clean(data.get("last_error_fa")),
    clean(data.get("next_retry_at"), 64),
]))
PYEOF
)" || return 1
    else
        # بدون python3 همان خواندن سادهٔ قدیمی: فیلدهای رشته‌ای/بولین
        # مستقیم از JSON برداشته می‌شوند.
        local field value
        parsed=""
        for field in ip state not_after last_error_fa next_retry_at; do
            value="$(sed -n "s/.*\"${field}\"[[:space:]]*:[[:space:]]*\"\([^\"]*\)\".*/\1/p" \
                "${IP_CERT_STATUS_FILE}" | head -n 1 \
                | tr -d '\000-\010\013-\037\177' | cut -c1-300)"
            if [ "${field}" = "state" ]; then
                case "${value}" in
                    valid|pending|failed|disabled) : ;;
                    *) value="" ;;
                esac
            fi
            if [ "${field}" = "not_after" ]; then
                local https_value
                https_value="$(sed -n 's/.*"https"[[:space:]]*:[[:space:]]*\(true\|false\).*/\1/p' \
                    "${IP_CERT_STATUS_FILE}" | head -n 1)"
                [ "${https_value}" = "true" ] || https_value="false"
                parsed="${parsed}$(printf '\037')${https_value}"
            fi
            parsed="${parsed}$(printf '\037')${value}"
        done
        parsed="${parsed#$(printf '\037')}"
        [ -n "${parsed}" ] || return 1
    fi
    IFS="$(printf '\037')" read -r IP_CERT_IP IP_CERT_STATE IP_CERT_HTTPS \
        IP_CERT_NOT_AFTER IP_CERT_ERROR_FA IP_CERT_NEXT_RETRY <<EOF_CERT
${parsed}
EOF_CERT
    [ "${IP_CERT_HTTPS}" = "true" ] || IP_CERT_HTTPS="false"
    IP_CERT_FOUND=1
    return 0
}

# بعد از شروع سرویس در نصب/آپدیت IP: فقط وقتی صدور در جریان است
# (state=pending و هنوز https فعال نشده) حداکثر حدود ۹۰ ثانیه هر
# ۳ ثانیه وضعیت دوباره خوانده می‌شود؛ بقیهٔ حالت‌ها همان لحظه چاپ
# می‌شوند و نصب برای گواهی معطل نمی‌ماند.
wait_for_ip_cert_status() {
    load_ip_cert_status || true
    # Round 18: never poll past the helper's shared deadline.
    case "${RMD_PANEL_INSTALL_DEADLINE_EPOCH:-}" in
        ''|*[!0-9]*) : ;;
        *)
            local _remain=$((RMD_PANEL_INSTALL_DEADLINE_EPOCH - $(date +%s)))
            if [ "${_remain}" -lt 90 ]; then
                IP_CERT_POLL_ATTEMPTS=0
                [ "${_remain}" -gt 0 ] \
                    && IP_CERT_POLL_ATTEMPTS=$((_remain / 3))
            fi
            ;;
    esac
    local attempt=0
    while [ "${IP_CERT_STATE}" = "pending" ] \
        && [ "${IP_CERT_HTTPS}" != "true" ] \
        && [ "${attempt}" -lt "${IP_CERT_POLL_ATTEMPTS:-30}" ]; do
        attempt=$((attempt + 1))
        sleep "${IP_CERT_POLL_INTERVAL:-3}"
        load_ip_cert_status || true
    done
}

# خط‌های وضعیت گواهی IP برای زیر باکس اطلاعات ورود (نصب/آپدیت و
# --show-info): اگر https فعال است اعتبار و تمدید خودکار، وگرنه علت
# فارسی و راه‌حل و اینکه تلاش خودکار ادامه دارد.
print_ip_cert_status_lines() {
    if [ "${IP_CERT_HTTPS}" = "true" ]; then
        if [ -n "${IP_CERT_NOT_AFTER}" ]; then
            echo "  🔒 گواهی IP: معتبر تا ${IP_CERT_NOT_AFTER} (اعتبار هر گواهی حدود ۶ روز و تمدید خودکار است؛ پورت 80 باید از اینترنت باز بماند)."
        else
            echo "  🔒 گواهی IP: فعال است و پنل با HTTPS روی IP بالا است (اعتبار هر گواهی حدود ۶ روز و تمدید خودکار است؛ پورت 80 باید از اینترنت باز بماند)."
        fi
        if [ "${IP_CERT_STATE}" = "pending" ]; then
            echo "     تمدید گواهی در حال انجام است؛ تا تمام‌شدن، همین گواهی فعلی معتبر است."
        elif [ "${IP_CERT_STATE}" = "failed" ]; then
            echo "     ⚠ تمدید گواهی ناموفق بود${IP_CERT_ERROR_FA:+: ${IP_CERT_ERROR_FA}}؛ گواهی فعلی هنوز معتبر است و تلاش خودکار ادامه دارد${IP_CERT_NEXT_RETRY:+ (تلاش بعدی: ${IP_CERT_NEXT_RETRY})}."
        fi
        return 0
    fi
    case "${IP_CERT_STATE}" in
        pending)
            echo "  ⏳ گواهی IP در حال صدور است؛ پنل فعلاً با HTTP بالا است و صدور خودکار ادامه دارد. چند دقیقه بعد وضعیت را ببینید: rmd status" ;;
        failed)
            echo "  ⚠ صدور گواهی IP ناموفق بود${IP_CERT_ERROR_FA:+: ${IP_CERT_ERROR_FA}}"
            echo "     پنل فعلاً با HTTP بالا است و خودش دوره‌ای دوباره تلاش می‌کند${IP_CERT_NEXT_RETRY:+ (تلاش بعدی: ${IP_CERT_NEXT_RETRY})}." ;;
        disabled)
            echo "  ⚠ گواهی IP غیرفعال است؛ پنل با HTTP روی IP بالا است. برای فعال‌شدن صدور، نصب‌کننده را با --ip دوباره اجرا کنید." ;;
        valid)
            echo "  ⚠ گواهی IP صادر شده ولی https روی پنل فعال نیست؛ پنل فعلاً با HTTP بالا است و تلاش خودکار ادامه دارد. وضعیت را ببینید: rmd status" ;;
        *)
            echo "  ⏳ وضعیت گواهی IP هنوز ثبت نشده است؛ پنل فعلاً با HTTP بالا است و صدور خودکار در پس‌زمینه تلاش می‌شود. وضعیت را ببینید: rmd status" ;;
    esac
    echo "     راه‌حل صدور: پورت 80 باید از اینترنت باز باشد و IP عمومی واقعی همین سرور باشد (نه NAT یا IP خصوصی)؛ فایروال سرور و پنل ارائه‌دهنده را بررسی کنید."
}

admin_path_from_journal() {
    journalctl -u "${SERVICE_NAME}" --no-pager -n 300 2>/dev/null \
        | grep -oE '/[0-9a-f]{16}/(dash|ui)/' | tail -n 1 | cut -d/ -f2 || true
}

# سرویس باید ۵ ثانیهٔ پیاپی فعال بماند (کرش‌لوپ هم «بالا نیامدن» است).
service_stays_up() {
    local stable=0 attempt=0
    while [ "${attempt}" -lt 60 ]; do
        attempt=$((attempt + 1))
        if systemctl is-active --quiet "${SERVICE_NAME}"; then
            stable=$((stable + 1))
            if [ "${stable}" -ge 5 ]; then
                return 0
            fi
        else
            stable=0
            # Fail fast on a dead unit instead of burning the
            # whole window; Restart=always crash loops surface
            # as repeated activating/failed cycles.
            if [ "${attempt}" -gt 3 ] \
                && systemctl is-failed --quiet "${SERVICE_NAME}" 2>/dev/null; then
                return 1
            fi
        fi
        sleep 1
    done
    return 1
}

# Real panel port + admin path from the running daemon's control
# socket (database-backed). config.json can be stale: a port
# changed in the panel or via `rmd port` lives in the DB and wins
# over the file, so probing only the config port can fail a
# healthy update and roll it back. Prints "<port> <admin_path>"
# (either may be empty when unavailable).
panel_control_settings() {
    local sock_path="${RMD_CTRL_SOCK:-/run/whiteprivatedns/control.sock}"
    [ -S "${sock_path}" ] || return 0
    command -v python3 >/dev/null 2>&1 || return 0
    RMD_CTRL_SOCK="${sock_path}" python3 - <<'PYEOF' 2>/dev/null
import json, os, socket
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(3)
try:
    sock.connect(os.environ["RMD_CTRL_SOCK"])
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
}

panel_control_port() {
    local settings
    settings="$(panel_control_settings)"
    printf '%s' "${settings%% *}"
}

# Admin path for the identity probe: control socket first, then
# the first-boot admin-path.txt, then the journal dashboard line.
panel_admin_path() {
    local settings admin=""
    settings="$(panel_control_settings)"
    admin="${settings#* }"
    [ "${admin}" != "${settings}" ] || admin=""
    if [ -z "${admin}" ] \
        && [ -f "${INSTALL_DIR:-/opt/rmd-panel}/admin-path.txt" ]; then
        admin="$(head -n 1 "${INSTALL_DIR:-/opt/rmd-panel}/admin-path.txt" \
            2>/dev/null | tr -d '[:space:]')"
    fi
    if [ -z "${admin}" ] && type admin_path_from_journal >/dev/null 2>&1; then
        admin="$(admin_path_from_journal)"
    fi
    case "${admin}" in
        *[!0-9a-f]*|"") return 0 ;;
    esac
    [ "${#admin}" -eq 16 ] && printf '%s' "${admin}"
}

# Listener owner check: when ss reports the owning pid, it must
# be the unit's MainPID — another process squatting on the panel
# port (or a stale daemon) is not panel health. No pid info
# (ss without -p support/permissions) skips the check.
panel_listener_owner_ok() { # panel_listener_owner_ok <port>
    local port="$1" main_pid="" line pid=""
    command -v ss >/dev/null 2>&1 || return 0
    main_pid="$(systemctl show "${SERVICE_NAME}" \
        --property=MainPID --value 2>/dev/null || true)"
    case "${main_pid}" in ''|*[!0-9]*|0) return 0 ;; esac
    line="$(ss -tlnp 2>/dev/null \
        | grep -E "[:.]${port}[[:space:]]" | head -n 1 || true)"
    [ -n "${line}" ] || return 0
    pid="$(printf '%s' "${line}" \
        | grep -oE 'pid=[0-9]+' | head -n 1 | cut -d= -f2 || true)"
    [ -n "${pid}" ] || return 0
    [ "${pid}" = "${main_pid}" ]
}

# Identity probe: the panel's own version endpoint under the
# hidden admin path must answer 200 with the v2 API identity and
# (when known) the exact expected version. Any HTTP answer used
# to count — a foreign process on the port, or the panel itself
# returning 500, read as "healthy" and a broken update shipped.
panel_identity_probe() { # panel_identity_probe <port> <admin_path> [expected_version]
    local port="$1" admin_path="$2" expected="${3:-}"
    [ -n "${port}" ] && [ -n "${admin_path}" ] || return 1
    command -v curl >/dev/null 2>&1 || return 1
    local host scheme out code body version
    for host in 127.0.0.1 "[::1]"; do
        for scheme in https http; do
            out="$(curl -gsk --connect-timeout 2 --max-time 3 \
                -w '\n%{http_code}' \
                "${scheme}://${host}:${port}/${admin_path}/api/v2/version" \
                2>/dev/null || true)"
            code="$(printf '%s' "${out}" | tail -n 1)"
            [ "${code}" = "200" ] || continue
            body="$(printf '%s' "${out}" | sed '$d')"
            case "${body}" in
                *'"api":"v2"'*|*'"api": "v2"'*) : ;;
                *) continue ;;
            esac
            version="$(printf '%s' "${body}" \
                | grep -oE '"version":\{"version":"[^"]+"' | head -n 1 \
                | sed -n 's/.*:"\([^"]*\)"$/\1/p' || true)"
            if [ -z "${version}" ]; then
                version="$(printf '%s' "${body}" \
                    | grep -oE '"version":"[0-9]+\.[0-9]+\.[0-9]+[^"]*"' \
                    | head -n 1 | sed -n 's/.*:"\([^"]*\)"$/\1/p' || true)"
            fi
            case "${version}" in
                [0-9]*.[0-9]*.[0-9]*) : ;;
                *) continue ;;
            esac
            if [ -n "${expected}" ]; then
                local want="${expected#v}" got="${version#v}"
                want="${want%%-*}"; got="${got%%-*}"
                [ "${got}" = "${want}" ] || continue
            fi
            return 0
        done
    done
    return 1
}

# Health = unit active AND identity endpoint answering the
# expected version AND listener owned by the unit, for several
# consecutive probes with the same MainPID (a crash-looping or
# restarting daemon must not pass on one lucky answer). The
# window must cover the daemon's synchronous pre-listen work:
# on a domain install with no usable certificate, boot issuance
# blocks up to 5 minutes before the panel binds; in IP mode with
# no valid IP certificate the boot attempt blocks up to 90s.
# Sets HEALTH_RESULT=ok|timeout|failed|loopback and, when the
# daemon answers on its real (DB) port, updates PANEL_PORT.
panel_health_check() { # panel_health_check [expected_version]
    update_operation_guard_phase health-check
    HEALTH_RESULT="timeout"
    local expected="${1:-${EXPECTED_PANEL_VERSION:-}}"
    local deadline_sec="${RMD_PANEL_HEALTH_DEADLINE_SEC:-390}"
    case "${deadline_sec}" in *[!0-9]*|"") deadline_sec=390 ;; esac
    # Round 18: under the update helper's shared deadline, cap
    # this health window so the rollback tail (stop + rollback
    # health + margin, 450s) still fits inside the budget the
    # helper unit paid for. Without a deadline nothing changes.
    case "${RMD_PANEL_INSTALL_DEADLINE_EPOCH:-}" in
        ''|*[!0-9]*) : ;;
        *)
            local _remain=$((RMD_PANEL_INSTALL_DEADLINE_EPOCH - $(date +%s)))
            if [ "${_remain}" -gt 510 ] \
                && [ "${deadline_sec}" -gt $((_remain - 450)) ]; then
                deadline_sec=$((_remain - 450))
            fi
            ;;
    esac
    local need="${RMD_PANEL_HEALTH_PROBES:-3}"
    case "${need}" in *[!0-9]*|"") need=3 ;; esac
    [ "${need}" -ge 1 ] || need=3
    local start now elapsed last_progress=0 inactive_streak=0
    local consecutive=0 last_pid=""
    start="$(date +%s)"
    local candidates port admin_path settings control_port listen_lines
    while :; do
        now="$(date +%s)"
        elapsed=$((now - start))
        local unit_active=0 main_pid=""
        if systemctl is-active --quiet "${SERVICE_NAME}" 2>/dev/null; then
            unit_active=1
            inactive_streak=0
            main_pid="$(systemctl show "${SERVICE_NAME}" \
                --property=MainPID --value 2>/dev/null || true)"
        else
            inactive_streak=$((inactive_streak + 1))
            consecutive=0; last_pid=""
        fi
        if [ "${unit_active}" = "1" ]; then
            settings="$(panel_control_settings)"
            control_port="${settings%% *}"
            admin_path="${settings#* }"
            [ "${admin_path}" != "${settings}" ] || admin_path=""
            if [ -z "${admin_path}" ]; then
                admin_path="$(panel_admin_path)"
            fi
            candidates="${PANEL_PORT:-}"
            if [ -n "${control_port}" ] \
                && [ "${control_port}" != "${PANEL_PORT:-}" ]; then
                candidates="${candidates} ${control_port}"
            fi
            local probe_ok=0 probe_port=""
            for port in ${candidates}; do
                [ -n "${port}" ] || continue
                if panel_identity_probe "${port}" "${admin_path}" \
                        "${expected}" \
                    && panel_listener_owner_ok "${port}"; then
                    probe_ok=1; probe_port="${port}"
                    break
                fi
            done
            if [ "${probe_ok}" = "1" ]; then
                # IP mode must answer beyond loopback: a
                # loopback-only bind means the DB tls record has
                # neither domain nor ip_mode.
                if [ "${IP_MODE:-0}" = "1" ] \
                    && command -v ss >/dev/null 2>&1; then
                    listen_lines="$(ss -tln 2>/dev/null \
                        | grep -E "[:.]${probe_port}[[:space:]]" || true)"
                    case "${listen_lines}" in
                        *"0.0.0.0:${probe_port}"*|*"[::]:${probe_port}"*|*"*:${probe_port}"*)
                            : ;;
                        *":${probe_port}"*)
                            if printf '%s\n' "${listen_lines}" \
                                | grep -Ev '127\.0\.0\.1:|\[::1\]:' \
                                | grep -q ":${probe_port}"; then
                                :
                            else
                                HEALTH_RESULT="loopback"
                                return 1
                            fi
                            ;;
                        *) : ;; # ss raced the bind; identity wins
                    esac
                fi
                if [ "${probe_port}" != "${PANEL_PORT:-}" ]; then
                    warn "پورت واقعی پنل در دیتابیس ${probe_port} است، نه پورت کانفیگ (${PANEL_PORT:-نامشخص})؛ سلامت روی همان پورت واقعی بررسی شد."
                    PANEL_PORT="${probe_port}"
                fi
                if [ -n "${main_pid}" ] && [ "${main_pid}" != "0" ] \
                    && [ -n "${last_pid}" ] \
                    && [ "${main_pid}" != "${last_pid}" ]; then
                    consecutive=0 # restarted mid-probe: start over
                fi
                last_pid="${main_pid}"
                consecutive=$((consecutive + 1))
                if [ "${consecutive}" -ge "${need}" ]; then
                    HEALTH_RESULT="ok"
                    return 0
                fi
                sleep 1
                continue
            fi
            consecutive=0; last_pid=""
        fi
        if systemctl is-failed --quiet "${SERVICE_NAME}" 2>/dev/null; then
            HEALTH_RESULT="failed"
            return 1
        fi
        if [ "${inactive_streak}" -ge 15 ]; then
            HEALTH_RESULT="failed"
            return 1
        fi
        if [ "${elapsed}" -ge "${deadline_sec}" ]; then
            HEALTH_RESULT="timeout"
            return 1
        fi
        if [ $((elapsed - last_progress)) -ge 15 ]; then
            last_progress="${elapsed}"
            local hint=""
            hint="$(journalctl -u "${SERVICE_NAME}" --no-pager -n 30 2>/dev/null \
                | grep -E '\[(TLS|ACME|Web|Main)\]' | tail -n 1 \
                | cut -c1-200 || true)"
            info "منتظر بالا آمدن پنل روی پورت ${PANEL_PORT:-نامشخص}… (${elapsed} ثانیه از ${deadline_sec}؛ صدور گواهی/مهاجرت روی سرور کم‌منابع ممکن است چند دقیقه طول بکشد)${hint:+ — آخرین لاگ: ${hint}}"
        fi
        sleep 2
    done
}

# ------------------------------------------------------------------------------
# Round 19: default-node (built-in DNS/SNI engine) preflight + health.
# The panel web port answering was the only health proof, and node
# port conflicts (53/80/443/853/8443/game) were discovered only
# after apt/config/env/resolver/firewall changes — or never, when
# the engine failed to bind and the panel stayed up without DNS.
# --with-node (separate node owns the ports) and a disabled
# default node are a different topology: no port conflict is
# claimed for them, and health reports the node as off instead of
# demanding listeners.
# ------------------------------------------------------------------------------

# panel_control_default_node: "<enabled> <running>" (1/0) from the
# running daemon's control socket — the DB-backed switch is
# authoritative over config.json. Empty when unavailable.
panel_control_default_node() {
    local sock_path="${RMD_CTRL_SOCK:-/run/whiteprivatedns/control.sock}"
    [ -S "${sock_path}" ] || return 0
    command -v python3 >/dev/null 2>&1 || return 0
    RMD_CTRL_SOCK="${sock_path}" python3 - <<'PYEOF' 2>/dev/null
import json, os, socket
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(3)
try:
    sock.connect(os.environ["RMD_CTRL_SOCK"])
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
except Exception:
    raise SystemExit(0)
if "default_node_enabled" not in settings:
    raise SystemExit(0)
print("%d %d" % (1 if settings.get("default_node_enabled") else 0,
                 1 if settings.get("default_node_running") else 0))
PYEOF
}

# panel_default_node_state: on|off|unknown — the state this run
# will leave the built-in node in. Explicit --with-node/
# --without-node wins, then a pending desired-state marker, then
# the running daemon's DB switch, then config.json's seed. A
# fresh install defaults on. An existing config with no dns/
# sniproxy switch and no running daemon is unknown (the DB may
# hold either state), never guessed.
panel_default_node_state() {
    if [ "${WITH_NODE_GIVEN:-0}" = "1" ]; then
        if [ "${WITH_NODE:-0}" = "1" ]; then
            printf 'off'
        else
            printf 'on'
        fi
        return 0
    fi
    local marker="${INSTALL_DIR:-/opt/rmd-panel}/default-node.desired"
    if [ -f "${marker}" ] && [ ! -L "${marker}" ]; then
        case "$(head -n 1 "${marker}" 2>/dev/null | tr -d '[:space:]')" in
            on) printf 'on'; return 0 ;;
            off) printf 'off'; return 0 ;;
        esac
    fi
    local control enabled running
    control="$(panel_control_default_node)"
    if [ -n "${control}" ]; then
        enabled="${control%% *}"; running="${control#* }"
        if [ "${enabled}" = "1" ]; then
            printf 'on'
        else
            printf 'off'
        fi
        return 0
    fi
    local cfg="${INSTALL_DIR:-/opt/rmd-panel}/config.json"
    if [ ! -f "${cfg}" ]; then
        printf 'on'
        return 0
    fi
    if command -v python3 >/dev/null 2>&1; then
        python3 - "${cfg}" <<'PYEOF' 2>/dev/null || printf 'unknown'
import json, sys
try:
    cfg = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception:
    print("unknown"); raise SystemExit(0)
states = []
for section in ("dns", "sniproxy"):
    sec = cfg.get(section) if isinstance(cfg, dict) else None
    if isinstance(sec, dict) and isinstance(sec.get("enabled"), bool):
        states.append(sec["enabled"])
if not states or len(set(states)) > 1:
    print("unknown")
else:
    print("on" if states[0] else "off")
PYEOF
        return 0
    fi
    printf 'unknown'
}

# panel_default_node_ports: "dns dot doh http https game_tls
# game_xmpp riot_rtm riot_patch" from config.json over the
# built-in defaults. DNS/DoT/DoH 0 means the default; SNI/game
# 0 means that listener is disabled (panel settings semantics).
panel_default_node_ports() {
    local cfg="${INSTALL_DIR:-/opt/rmd-panel}/config.json"
    if [ -f "${cfg}" ] && command -v python3 >/dev/null 2>&1; then
        python3 - "${cfg}" <<'PYEOF' 2>/dev/null && return 0
import json, sys
try:
    cfg = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception:
    cfg = {}
dns = cfg.get("dns") if isinstance(cfg, dict) else None
sni = cfg.get("sniproxy") if isinstance(cfg, dict) else None
dns = dns if isinstance(dns, dict) else {}
sni = sni if isinstance(sni, dict) else {}
def port(sec, key, default, zero_default):
    try:
        value = int(sec.get(key) or 0)
    except Exception:
        value = 0
    if value == 0:
        return default if zero_default else 0
    if value < 0 or value > 65535:
        return default if zero_default else 0
    return value
print("%d %d %d %d %d %d %d %d %d" % (
    port(dns, "port", 53, True), port(dns, "dot_port", 853, True),
    port(dns, "doh_port", 8443, True), port(sni, "http_port", 80, False),
    port(sni, "https_port", 443, False),
    port(sni, "game_chat_tls_port", 5223, False),
    port(sni, "game_chat_xmpp_port", 5222, False),
    port(sni, "riot_rtm_port", 2099, False),
    port(sni, "riot_patcher_port", 8393, False)))
PYEOF
    fi
    printf '53 853 8443 80 443 5223 5222 2099 8393'
}

# resolv_conf_usable <path>: 0 when path (following symlinks)
# is a readable file carrying at least one nameserver that is
# not the systemd-resolved stub 127.0.0.53 -- the stub this
# installer disables to free port 53, so a resolv.conf naming
# only it resolves nothing once the drop-in lands.
resolv_conf_usable() {
    [ -f "$1" ] || return 1
    grep -E '^[[:space:]]*nameserver[[:space:]]+' "$1" 2>/dev/null \
        | grep -qvE 'nameserver[[:space:]]+127\.0\.0\.53([[:space:]]|$)'
}

# panel_resolver_repair <resolv_conf> <upstream_resolv_conf>:
# round 58. Every symlink used to be replaced with a public-
# resolver file, clobbering NetworkManager/resolvconf/operator
# setups that were perfectly healthy. Now:
#   - a usable resolv.conf (symlink to upstream/NM/operator
#     file, or a valid regular file) is left byte-for-byte
#     untouched;
#   - an unusable one (stub-only symlink/file, dangling,
#     missing, no nameserver) is repointed at systemd-
#     resolved's upstream file, which resolved keeps current
#     with DHCP -- no public resolver is written;
#   - only when no usable upstream exists either is a public
#     resolver file written, because the host would otherwise
#     be left with no resolver at all.
# Sets PANEL_RESOLVER_ACTION to kept|upstream|public.
# Non-zero only when the repair itself failed.
panel_resolver_repair() {
    local resolv="$1" upstream="$2" dir tmp
    PANEL_RESOLVER_ACTION=kept
    if resolv_conf_usable "${resolv}"; then
        return 0
    fi
    dir="$(dirname "${resolv}")"
    if [ "${resolv}" != "${upstream}" ] \
        && resolv_conf_usable "${upstream}"; then
        tmp="$(mktemp -u "${dir}/.resolv.conf.XXXXXX")" || return 1
        ln -s "${upstream}" "${tmp}" || { rm -f "${tmp}"; return 1; }
        atomic_replace "${tmp}" "${resolv}" \
            || { rm -f "${tmp}"; return 1; }
        PANEL_RESOLVER_ACTION=upstream
        return 0
    fi
    tmp="$(mktemp "${dir}/.resolv.conf.XXXXXX")" || return 1
    if ! printf 'nameserver 1.1.1.1\nnameserver 8.8.8.8\noptions timeout:2 attempts:2\n' \
            > "${tmp}"; then
        rm -f "${tmp}"
        return 1
    fi
    chmod 0644 "${tmp}"
    atomic_replace "${tmp}" "${resolv}" \
        || { rm -f "${tmp}"; return 1; }
    PANEL_RESOLVER_ACTION=public
    return 0
}

# panel_node_listeners: TSV "proto addr port pid proc" from ss.
# Non-zero when ss is missing or fails (caller warns explicitly
# instead of silently skipping the check).
panel_node_listeners() {
    command -v ss >/dev/null 2>&1 || return 1
    local out
    out="$(ss -H -lntup 2>/dev/null || ss -H -lntu 2>/dev/null)" || return 1
    printf '%s\n' "${out}" | awk '
        NF >= 5 {
            proto = $1; local = $5
            n = split(local, parts, ":")
            port = parts[n]
            addr = substr(local, 1, length(local) - length(port) - 1)
            gsub(/^\[|\]$/, "", addr)
            proc = ""; pid = ""
            if (match($0, /\(\("[^"]+"/)) {
                proc = substr($0, RSTART + 3, RLENGTH - 4)
            }
            if (match($0, /pid=[0-9]+/)) {
                pid = substr($0, RSTART + 4, RLENGTH - 4)
            }
            printf "%s\t%s\t%s\t%s\t%s\n", proto, addr, port, pid, proc
        }'
}

# panel_node_preflight: read-only, before any change (apt,
# config, env, resolver, firewall, binary). The legacy
# whiteprivatedns service and foreign listeners on the default
# node's ports stop the install here with nothing changed.
panel_node_preflight() {
    if systemctl is-active --quiet whiteprivatedns 2>/dev/null; then
        if [ "${DRY_RUN:-0}" = "1" ]; then
            warn "سرویس قدیمی whiteprivatedns روی این سرور فعال است؛ نصب واقعی قبل از هر تغییری متوقف می‌شود تا آن را متوقف کنید (systemctl stop whiteprivatedns)."
            return 0
        fi
        die "سرویس قدیمی whiteprivatedns روی این سرور فعال است و پورت‌ها را گرفته است. اول آن را متوقف کنید (systemctl stop whiteprivatedns) و بعد دوباره اجرا کنید؛ چیزی تغییر نکرد."
    fi
    local state
    state="$(panel_default_node_state)"
    if [ "${state}" = "off" ]; then
        info "نود پیش‌فرض داخلی خاموش است (--with-node یا تنظیم فعلی پنل)؛ پورت‌های 53/80/443 برای نود جدا می‌ماند و تعارض پورت نود برای پنل بررسی نمی‌شود."
        return 0
    fi
    local listeners
    if ! listeners="$(panel_node_listeners)"; then
        warn "ابزار ss پیدا نشد یا اجرا نشد؛ اشغال‌بودن پورت‌های نود پیش‌فرض (53/80/443/853/8443) قبل از نصب بررسی نشد. اگر سرویسی آن‌ها را گرفته باشد نود داخلی بالا نمی‌آید و در بررسی سلامت پایان نصب صریح هشدار داده می‌شود."
        return 0
    fi
    local dns dot doh http https gtls gxmpp rtm patch
    read -r dns dot doh http https gtls gxmpp rtm patch <<EOF_NODE_PORTS
$(panel_default_node_ports)
EOF_NODE_PORTS
    local main_pid=""
    if systemctl is-active --quiet "${SERVICE_NAME}" 2>/dev/null; then
        main_pid="$(systemctl show "${SERVICE_NAME}" \
            --property=MainPID --value 2>/dev/null || true)"
        case "${main_pid}" in ''|*[!0-9]*|0) main_pid="" ;; esac
    fi
    local specs="udp:${dns}:DNS tcp:${dns}:DNS tcp:${http}:HTTP tcp:${https}:HTTPS/SNI tcp:${dot}:DoT tcp:${doh}:DoH tcp:${gxmpp}:چت بازی tcp:${gtls}:چت بازی TLS tcp:${rtm}:بازی tcp:${patch}:بازی"
    local conflicts="" separate_node=0 spec proto port label
    local lproto laddr lport lpid lproc
    for spec in ${specs}; do
        proto="${spec%%:*}"; label="${spec##*:}"
        port="$(printf '%s' "${spec}" | cut -d: -f2)"
        case "${port}" in ''|*[!0-9]*|0) continue ;; esac
        while IFS="$(printf '\t')" read -r lproto laddr lport lpid lproc; do
            [ "${lproto}" = "${proto}" ] || continue
            [ "${lport}" = "${port}" ] || continue
            # Own panel already owning its node ports is the
            # update case, not a conflict.
            if [ -n "${main_pid}" ] && [ "${lpid}" = "${main_pid}" ]; then
                continue
            fi
            # systemd-resolved stub: section 8 frees it before
            # the daemon starts.
            if [ "${port}" = "53" ]; then
                case "${laddr}" in
                    127.0.0.53|127.0.0.54) continue ;;
                esac
            fi
            case "${lproc}" in
                rmd-node*) separate_node=1 ;;
            esac
            conflicts="${conflicts}
  - ${proto}/${port} (${label}) اشغال است${lproc:+ (پروسه: ${lproc}${lpid:+، pid ${lpid}})}"
        done <<EOF_LISTENERS
${listeners}
EOF_LISTENERS
    done
    if [ -z "${conflicts}" ]; then
        ok "preflight نود پیش‌فرض سالم است: پورت‌های DNS/SNI روی این سرور آزادند یا در اختیار خود پنل‌اند."
        return 0
    fi
    if [ "${state}" = "unknown" ]; then
        if [ "${separate_node}" = "1" ]; then
            info "پورت‌های نود روی این سرور در اختیار نود جداست و وضعیت نود پیش‌فرض از کانفیگ معلوم نیست؛ نصب ادامه پیدا می‌کند و سلامت نود در پایان صریح بررسی می‌شود."
        else
            warn "وضعیت نود پیش‌فرض از کانفیگ معلوم نیست و این پورت‌ها اشغال‌اند:${conflicts}
اگر نود پیش‌فرض در دیتابیس پنل فعال باشد بالا نمی‌آید؛ سلامت نود در پایان نصب صریح بررسی و هشدار داده می‌شود."
        fi
        return 0
    fi
    if [ "${DRY_RUN:-0}" = "1" ]; then
        warn "پورت‌های نود پیش‌فرض داخلی پنل اشغال‌اند:${conflicts}
نصب واقعی قبل از هر تغییری متوقف می‌شود؛ سرویس اشغال‌کننده را متوقف کنید یا با --with-node اجرا کنید تا نود پیش‌فرض خاموش شود و پورت‌ها برای نود جدا بماند."
        return 0
    fi
    die "پورت‌های نود پیش‌فرض داخلی پنل اشغال‌اند و نصب قبل از هر تغییری متوقف شد:${conflicts}
سرویس اشغال‌کننده را متوقف کنید، یا اگر نود جدا روی همین سرور می‌خواهید با --with-node اجرا کنید تا نود پیش‌فرض خاموش شود و پورت‌ها برای نود جدا بماند. چیزی تغییر نکرد و سرویس دیگری دست نخورد."
}

# panel_default_node_health: DNS/SNI engine proof after the web
# health passes. Sets NODE_HEALTH_RESULT=ok|off|failed|unknown
# and returns non-zero for failed/unknown so the caller warns
# explicitly instead of announcing a silent web-only success.
# The control socket's enabled+running is authoritative; ss
# listener ownership is the fallback when it is unavailable.
panel_default_node_health() {
    NODE_HEALTH_RESULT="unknown"
    local state
    state="$(panel_default_node_state)"
    local attempts="${RMD_PANEL_NODE_HEALTH_ATTEMPTS:-6}"
    case "${attempts}" in ''|*[!0-9]*) attempts=6 ;; esac
    [ "${attempts}" -ge 1 ] || attempts=1
    local attempt=0 control enabled running
    while [ "${attempt}" -lt "${attempts}" ]; do
        attempt=$((attempt + 1))
        control="$(panel_control_default_node)"
        if [ -n "${control}" ]; then
            enabled="${control%% *}"; running="${control#* }"
            if [ "${state}" = "off" ]; then
                if [ "${enabled}" = "0" ]; then
                    NODE_HEALTH_RESULT="off"
                    info "نود پیش‌فرض داخلی خاموش است؛ پورت‌های 53/80/443 برای نود جدا آزاد می‌ماند و سلامت پنل فقط وب است."
                    return 0
                fi
                NODE_HEALTH_RESULT="failed"
                warn "نود پیش‌فرض داخلی باید خاموش می‌بود (--with-node) ولی در پنل فعال گزارش شد؛ وضعیت نودها را در پنل بررسی کنید."
                return 1
            fi
            if [ "${enabled}" = "1" ] && [ "${running}" = "1" ]; then
                NODE_HEALTH_RESULT="ok"
                ok "نود پیش‌فرض داخلی فعال است و موتور DNS/SNI آن در حال اجراست."
                return 0
            fi
            if [ "${enabled}" = "0" ] && [ "${state}" = "unknown" ]; then
                NODE_HEALTH_RESULT="off"
                info "نود پیش‌فرض داخلی در پنل خاموش است؛ پورت‌های 53/80/443 برای نود جدا آزاد می‌ماند."
                return 0
            fi
            # Enabled but not running (or expected on, reported
            # off): retry briefly, the engine may still bind.
            [ "${attempt}" -lt "${attempts}" ] && sleep 1
            continue
        fi
        break
    done
    if [ -n "${control}" ]; then
        NODE_HEALTH_RESULT="failed"
        warn "پنل روی وب جواب می‌دهد ولی نود پیش‌فرض داخلی (DNS/SNI) در حال اجرا نیست؛ کاربر نود پیش‌فرض سرویس نمی‌گیرد. علت معمول اشغال‌بودن پورت‌های 53/80/443 است؛ لاگ را ببینید: journalctl -u ${SERVICE_NAME} -n 80 --no-pager"
        return 1
    fi
    if [ "${state}" = "off" ]; then
        NODE_HEALTH_RESULT="off"
        info "نود پیش‌فرض داخلی خاموش است؛ پورت‌های 53/80/443 برای نود جدا آزاد می‌ماند و سلامت پنل فقط وب است."
        return 0
    fi
    # Fallback: core listeners owned by the panel MainPID.
    local listeners main_pid=""
    if ! listeners="$(panel_node_listeners)"; then
        NODE_HEALTH_RESULT="unknown"
        warn "سلامت نود پیش‌فرض داخلی (DNS/SNI) بررسی نشد: سوکت کنترل پنل و ابزار ss در دسترس نیستند؛ فقط سلامت وب پنل تأیید شده است. وضعیت نود را در پنل بررسی کنید."
        return 1
    fi
    main_pid="$(systemctl show "${SERVICE_NAME}" \
        --property=MainPID --value 2>/dev/null || true)"
    case "${main_pid}" in ''|*[!0-9]*|0) main_pid="" ;; esac
    local dns dot doh http https gtls gxmpp rtm patch
    read -r dns dot doh http https gtls gxmpp rtm patch <<EOF_NODE_PORTS2
$(panel_default_node_ports)
EOF_NODE_PORTS2
    local spec proto port found missing="" foreign=""
    local lproto laddr lport lpid lproc
    for spec in "udp:${dns}" "tcp:${dns}" "tcp:${http}" "tcp:${https}"; do
        proto="${spec%%:*}"; port="${spec##*:}"
        case "${port}" in ''|*[!0-9]*|0) continue ;; esac
        found=0
        while IFS="$(printf '\t')" read -r lproto laddr lport lpid lproc; do
            [ "${lproto}" = "${proto}" ] || continue
            [ "${lport}" = "${port}" ] || continue
            if [ -n "${main_pid}" ] && [ "${lpid}" = "${main_pid}" ]; then
                found=1
            elif [ -n "${lpid}" ]; then
                foreign="${foreign} ${proto}/${port}"
            else
                found=2
            fi
        done <<EOF_LISTENERS2
${listeners}
EOF_LISTENERS2
        [ "${found}" = "0" ] && missing="${missing} ${proto}/${port}"
        [ "${found}" = "2" ] && missing="${missing} ${proto}/${port}(مالک نامشخص)"
    done
    if [ -z "${missing}" ] && [ -z "${foreign}" ]; then
        NODE_HEALTH_RESULT="ok"
        ok "نود پیش‌فرض داخلی فعال است و شنونده‌های DNS/SNI در اختیار خود پنل‌اند."
        return 0
    fi
    NODE_HEALTH_RESULT="failed"
    warn "پنل روی وب جواب می‌دهد ولی سلامت نود پیش‌فرض داخلی (DNS/SNI) تأیید نشد${missing:+؛ شنوندهٔ خود پنل پیدا نشد:${missing}}${foreign:+؛ پورت در اختیار پروسهٔ دیگری است:${foreign}}. کاربر نود پیش‌فرض ممکن است سرویس نگیرد؛ لاگ را ببینید: journalctl -u ${SERVICE_NAME} -n 80 --no-pager"
    return 1
}

# کپی یک فایل داخل بکاپ pre-update بدون دنبال‌کردن symlink: منبع
# symlink (کاشته‌شده در پوشهٔ قابل‌نوشتن سرویس) کپی نمی‌شود و مقصد هم
# اول پاک می‌شود تا cp از روی symlink مقصد روی فایل دیگری ننویسد.
copy_into_backup() { # copy_into_backup <src> <dest-name>
    [ -f "$1" ] && [ ! -L "$1" ] || return 0
    # Temp + byte-compare + fsync + rename + dir fsync: a copy
    # truncated by a full disk (or lost to a power cut) must
    # never become the backup a rollback restores.
    local tmp
    tmp="$(mktemp "${BACKUP_DIR}/.copy.XXXXXX")" || return 1
    cp -a "$1" "${tmp}" || { rm -f "${tmp}"; return 1; }
    cmp -s "$1" "${tmp}" || { rm -f "${tmp}"; return 1; }
    chmod 0600 "${tmp}"
    fsync_path "${tmp}"
    mv -f "${tmp}" "${BACKUP_DIR}/$2" || return 1
    fsync_path "${BACKUP_DIR}"
}

# بکاپ قبل از آپدیت در دو مرحله و در یک پوشه: اول کانفیگ/env قبل از
# اینکه مهاجرت کانفیگ یا بازنویسی env آن‌ها را عوض کند، بعد دیتابیس و
# کلید وقتی سرویس متوقف است تا کپی یکدست باشد. مرحلهٔ دوم کانفیگ/env
# مرحلهٔ اول را بازنویسی نمی‌کند؛ فقط اگر مرحلهٔ اول نبوده (باینری هست
# ولی کانفیگ نبوده) همان‌ها را هم می‌گیرد.
backup_pre_update() { # backup_pre_update <config|data>
    local phase="$1"
    require_real_backups_dir
    if [ -z "${BACKUP_DIR}" ]; then
        BACKUP_DIR="${INSTALL_DIR}/backups/pre-update-$(date +%Y%m%d-%H%M%S)-$$"
        install -d -o root -g root -m 0700 \
            "${INSTALL_DIR}/backups" "${BACKUP_DIR}"
        # install -d follows a symlink swapped in after the
        # check; prove the result is still a real directory.
        require_real_backups_dir
        [ -d "${BACKUP_DIR}" ] && [ ! -L "${BACKUP_DIR}" ] \
            || die "پوشهٔ بکاپ قبل از آپدیت ساخته نشد؛ چیزی جایگزین نشد."
    fi
    if [ "${phase}" = "config" ]; then
        copy_into_backup "${INSTALL_DIR}/config.json" config.json \
            || die "بکاپ قبل از آپدیت کامل نشد (config.json کپی نشد)؛ چیزی جایگزین نشد. فضای دیسک را بررسی کنید."
        copy_into_backup "${ENV_FILE}" rmd-panel.env \
            || die "بکاپ قبل از آپدیت کامل نشد (rmd-panel.env کپی نشد)؛ چیزی جایگزین نشد. فضای دیسک را بررسی کنید."
        copy_into_backup "${INSTALL_DIR}/default-node.desired" default-node.desired
        # Round 14: the pending tls-mode marker is part of
        # the same consistent set -- without it a rollback
        # restored config/db but left (or dropped) the
        # operator's pending domain/IP instruction, so the
        # domain changed (or failed to change) by surprise.
        copy_into_backup "${INSTALL_DIR}/tls-mode.desired" tls-mode.desired
        copy_into_backup "${INSTALL_DIR}/tls-mode.current" tls-mode.current
        copy_into_backup "${INSTALL_DIR}/version.json" version.json
    else
        copy_into_backup "${INSTALL_DIR}/data.db" data.db
        copy_into_backup "${INSTALL_DIR}/data.db-wal" data.db-wal
        copy_into_backup "${INSTALL_DIR}/data.db-shm" data.db-shm
        copy_into_backup "${INSTALL_DIR}/master.key" master.key
        [ -f "${BACKUP_DIR}/config.json" ] \
            || copy_into_backup "${INSTALL_DIR}/config.json" config.json
        [ -f "${BACKUP_DIR}/rmd-panel.env" ] \
            || copy_into_backup "${ENV_FILE}" rmd-panel.env
        # A backup missing the database or its key is not a backup:
        # fail before replacing anything rather than report success.
        local essential
        for essential in data.db master.key; do
            if [ -f "${INSTALL_DIR}/${essential}" ] \
                && [ ! -s "${BACKUP_DIR}/${essential}" ]; then
                die "بکاپ قبل از آپدیت کامل نشد (${essential} کپی نشد)؛ چیزی جایگزین نشد. فضای دیسک و دسترسی ${INSTALL_DIR}/backups را بررسی کنید."
            fi
        done
    fi
}

# نگه‌داشتن یونیت فعلی برای rollback، بدون دنبال‌کردن symlink در هیچ
# طرف: یونیت symlink کپی نمی‌شود (محتوای هدفش مال ما نیست) و مقصد در
# پوشهٔ فقط‌روت اول پاک می‌شود تا cp روی فایل دیگری ننویسد. نسخهٔ
# قدیمیِ داخل INSTALL_DIR (قابل‌نوشتن سرویس) هم پاک می‌شود؛ rm فقط خود
# فایل/لینک را برمی‌دارد و هدف symlink را دست نمی‌زند.
save_prev_unit() {
    rm -f "${INSTALL_DIR}/.rmd-panel.unit.prev" 2>/dev/null || true
    if [ -f "${UNIT_FILE}" ] && [ ! -L "${UNIT_FILE}" ]; then
        mkdir -p "$(dirname "${PREV_UNIT_FILE}")"
        cp -f "${UNIT_FILE}" "${PREV_UNIT_FILE}.new" || return 1
        chmod 0644 "${PREV_UNIT_FILE}.new"
        atomic_replace "${PREV_UNIT_FILE}.new" "${PREV_UNIT_FILE}" \
            || return 1
    else
        rm -f "${PREV_UNIT_FILE}"
    fi
}


# --- .prev root pin (round 11) ---------------------------------------------
# The pin lives in root-only ENV_DIR: "<sha256> <version>".
# .prev itself stays in the service-writable install dir, so
# root must never execute it (the old -version probes ran a
# service-forgeable binary as root) and must never trust the
# service-writable .update-state.json checksum for it.
binary_version_as_service() { # <path> -> vX.Y.Z or empty; never root
    [ -f "$1" ] && [ ! -L "$1" ] || return 0
    command -v timeout >/dev/null 2>&1 || return 0
    if command -v runuser >/dev/null 2>&1 && id "${SERVICE_USER}" >/dev/null 2>&1; then
        runuser -u "${SERVICE_USER}" -- timeout 5 "$1" -version 2>/dev/null \
            | grep -oE 'v[0-9]+\.[0-9]+\.[0-9]+' | head -n 1 || true
    fi
}
write_prev_pin() { # pin the .prev snapshot just taken
    [ -f "${INSTALL_DIR}/rmd-panel.prev" ] \
        && [ ! -L "${INSTALL_DIR}/rmd-panel.prev" ] || return 1
    local sha version
    sha="$(sha256sum "${INSTALL_DIR}/rmd-panel.prev" | awk '{print $1}')"
    [ "${#sha}" -eq 64 ] || return 1
    version="$(binary_version_as_service "${INSTALL_DIR}/rmd-panel.prev")"
    install -d -o root -g "${SERVICE_USER}" -m 0750 "${ENV_DIR}" 2>/dev/null \
        || mkdir -p "${ENV_DIR}"
    printf '%s %s\n' "${sha}" "${version}" > "${PREV_PIN_FILE}.new" || return 1
    chmod 0600 "${PREV_PIN_FILE}.new"
    chown root:root "${PREV_PIN_FILE}.new" 2>/dev/null || true
    atomic_replace "${PREV_PIN_FILE}.new" "${PREV_PIN_FILE}"
}
# prev_pin_field <1|2>: sha / version from the root pin.
prev_pin_field() {
    [ -f "${PREV_PIN_FILE}" ] && [ ! -L "${PREV_PIN_FILE}" ] || return 0
    awk -v n="$1" '{print $n}' "${PREV_PIN_FILE}" 2>/dev/null | head -n 1
}
# verify_prev_pin: .prev exists, is a regular file, and
# matches the root pin exactly. No pin = no rollback: a
# legacy .prev recorded only in service-writable state is
# not trusted; one installer update re-pins it.
verify_prev_pin() {
    [ -f "${INSTALL_DIR}/rmd-panel.prev" ] \
        && [ ! -L "${INSTALL_DIR}/rmd-panel.prev" ] || return 1
    local want got
    want="$(prev_pin_field 1)"
    case "${want}" in *[!0-9a-f]*|"") return 1 ;; esac
    [ "${#want}" -eq 64 ] || return 1
    got="$(sha256sum "${INSTALL_DIR}/rmd-panel.prev" | awk '{print $1}')"
    [ "${got}" = "${want}" ]
}

# Sync .update-state.json with the .prev this installer just
# snapshotted. A manual installer update used to replace .prev
# while the state file kept the OLD snapshot's checksum/versions,
# so panel/helper rollback then refused the (correct) .prev as
# unverified — or verified against the wrong binary. Written
# atomically (temp + fsync + rename + dir fsync) with the backup
# dir the helper rollback restores config/env from.
sync_update_state() {
    [ "${HAD_PREV_BINARY:-0}" = "1" ] || return 0
    [ -f "${INSTALL_DIR}/rmd-panel.prev" ] || return 0
    local prev_sha prev_version failed_version
    # Version/checksum come from the root pin, never from
    # executing .prev as root (round 11).
    verify_prev_pin || return 1
    prev_sha="$(prev_pin_field 1)"
    prev_version="$(prev_pin_field 2)"
    failed_version="$(sed -n 's/.*"failed_version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' \
        "${INSTALL_DIR}/.update-state.json" 2>/dev/null | head -n 1)"
    # Rollback sync overrides: target is the version rolled back
    # TO and failed_version is the version rolled back FROM, so
    # state, .prev and the running binary agree afterwards.
    local target_version="${SYNC_TARGET_VERSION:-${EXPECTED_PANEL_VERSION:-}}"
    # Round 13: failed_version comes from the service-
    # writable state file and lands in JSON unescaped; only
    # a plain release version may pass.
    case "${failed_version}" in
        v[0-9]*.[0-9]*.[0-9]*|[0-9]*.[0-9]*.[0-9]*) : ;;
        *) failed_version="" ;;
    esac
    case "${failed_version}" in
        *[!A-Za-z0-9.-]*) failed_version="" ;;
    esac
    if [ -n "${SYNC_FAILED_VERSION:-}" ]; then
        failed_version="${SYNC_FAILED_VERSION}"
    elif [ -n "${failed_version}" ] \
        && [ "${failed_version}" = "${target_version}" ]; then
        # A deliberate manual update to the failed version clears
        # the auto-update block for it; any other stays.
        failed_version=""
    fi
    {
        printf '{"previous_version":"%s","target_version":"%s","started_at":%s,"previous_sha256":"%s","backup_dir":"%s"' \
            "${prev_version}" "${target_version}" \
            "$(date +%s)" "${prev_sha}" "${BACKUP_DIR:-}"
        if [ -n "${failed_version}" ]; then
            printf ',"failed_version":"%s"' "${failed_version}"
        fi
        printf '}\n'
    } | safe_write "${INSTALL_DIR}/.update-state.json" 0600 \
            "${SERVICE_USER}:${SERVICE_USER}"
}

# برگشت کامل به نسخهٔ قبلی: باینری و یونیت قبلی برمی‌گردند و سرویس قبلی
# دوباره فعال می‌شود. شکست daemon-reload این برگشت را متوقف نمی‌کند:
# اگر reload انجام نشده باشد systemd هنوز یونیت قبلیِ بارگذاری‌شده را
# دارد و restart همان را با باینری قبلی بالا می‌آورد؛ اگر reload بعدی
# موفق شود هم یونیت برگشته روی دیسک همان قبلی است. نبود باینری قبلی
# (نصب تازه) یعنی برگشتی در کار نیست و ۱ برمی‌گردد.
rollback_previous_panel() {
    # .prev is trusted only against the root pin (round 11):
    # never executed as root, never verified against the
    # service-writable state file.
    verify_prev_pin || return 1
    local prev_version from_version
    prev_version="$(prev_pin_field 2)"
    from_version="$(binary_version_as_service "${INSTALL_DIR}/rmd-panel")"
    # Rescue snapshot of the CURRENT set in root-only ENV_DIR
    # BEFORE stopping (round 11): a failure mid-rollback used
    # to return with the service stopped and a half-swapped
    # set, and nothing to restore. Now any failure after the
    # stop restores this set and restarts it; the snapshot is
    # deleted only after a healthy rollback or rescue, and
    # kept (path reported) when even the rescue fails.
    local keep_dir
    keep_dir="$(mktemp -d "${ENV_DIR}/.pre-rollback.XXXXXX" 2>/dev/null || true)"
    [ -n "${keep_dir}" ] || return 1
    chmod 0700 "${keep_dir}"
    local pair src
    if [ -f "${INSTALL_DIR}/rmd-panel" ] && [ ! -L "${INSTALL_DIR}/rmd-panel" ]; then
        cp -f "${INSTALL_DIR}/rmd-panel" "${keep_dir}/rmd-panel" \
            && chmod 0755 "${keep_dir}/rmd-panel" \
            || { rm -rf "${keep_dir}"; return 1; }
    fi
    for pair in "config.json:${INSTALL_DIR}/config.json" \
                "rmd-panel.env:${ENV_FILE}" \
                "default-node.desired:${INSTALL_DIR}/default-node.desired" \
                "tls-mode.desired:${INSTALL_DIR}/tls-mode.desired" \
                "tls-mode.current:${INSTALL_DIR}/tls-mode.current" \
                "rmd-panel.service:${UNIT_FILE}"; do
        src="${pair#*:}"
        if [ -f "${src}" ] && [ ! -L "${src}" ]; then
            cp -f "${src}" "${keep_dir}/${pair%%:*}" \
                || { rm -rf "${keep_dir}"; return 1; }
        fi
    done
    # restore_rescue: put the pre-rollback set back and restart.
    restore_rescue() {
        systemctl stop "${SERVICE_NAME}" >/dev/null 2>&1 || true
        local attempt=0
        while systemctl is-active --quiet "${SERVICE_NAME}" 2>/dev/null \
            && [ "${attempt}" -lt 15 ]; do
            attempt=$((attempt + 1)); sleep 1
        done
        if systemctl is-active --quiet "${SERVICE_NAME}" 2>/dev/null; then
            return 1
        fi
        local ok=1 pair2
        if [ -f "${keep_dir}/rmd-panel" ]; then
            safe_copy "${keep_dir}/rmd-panel" \
                "${INSTALL_DIR}/rmd-panel" 0755 || ok=0
        fi
        for pair2 in "config.json:${INSTALL_DIR}/config.json" \
                     "rmd-panel.env:${ENV_FILE}" \
                     "default-node.desired:${INSTALL_DIR}/default-node.desired" \
                     "tls-mode.desired:${INSTALL_DIR}/tls-mode.desired" \
                     "tls-mode.current:${INSTALL_DIR}/tls-mode.current"; do
            if [ -f "${keep_dir}/${pair2%%:*}" ]; then
                safe_copy "${keep_dir}/${pair2%%:*}" "${pair2#*:}" 0600 || ok=0
            elif [ "${pair2%%:*}" = "default-node.desired" ] \
                || [ "${pair2%%:*}" = "tls-mode.desired" ] \
                || [ "${pair2%%:*}" = "tls-mode.current" ]; then
                rm -f "${pair2#*:}"
            fi
        done
        # config AND the default-node marker belong to the
        # service user (round 12): safe_copy wrote the marker
        # root:root 0600, so the daemon could not read/delete
        # its one-shot desired-state marker after a rollback.
        chown "${SERVICE_USER}:${SERVICE_USER}" \
            "${INSTALL_DIR}/config.json" \
            "${INSTALL_DIR}/default-node.desired" \
            "${INSTALL_DIR}/tls-mode.desired" \
            "${INSTALL_DIR}/tls-mode.current" 2>/dev/null || true
        if [ -f "${keep_dir}/rmd-panel.service" ]; then
            cp -f "${keep_dir}/rmd-panel.service" "${UNIT_FILE}.new" \
                && chmod 0644 "${UNIT_FILE}.new" \
                && atomic_replace "${UNIT_FILE}.new" "${UNIT_FILE}" || ok=0
        fi
        systemctl daemon-reload >/dev/null 2>&1 || true
        systemctl restart "${SERVICE_NAME}" >/dev/null 2>&1 || ok=0
        [ "${ok}" = "1" ] && panel_health_check "${from_version}"
    }
    rollback_failed() {
        warn "برگشت به نسخهٔ قبلی وسط راه ناموفق بود؛ مجموعهٔ قبلیِ در حال اجرا برگردانده می‌شود…"
        if restore_rescue; then
            rm -rf "${keep_dir}"
            warn "پنل با همان نسخهٔ قبلیِ در حال اجرا برگشت و سالم است."
        else
            warn "برگرداندن مجموعهٔ قبلی هم کامل نشد؛ snapshot نجات در ${keep_dir} نگه داشته شد و پاک نشد. وضعیت: systemctl status ${SERVICE_NAME}"
        fi
        return 1
    }
    systemctl stop "${SERVICE_NAME}" >/dev/null 2>&1 || true
    local stop_attempt=0
    while systemctl is-active --quiet "${SERVICE_NAME}" 2>/dev/null \
        && [ "${stop_attempt}" -lt 15 ]; do
        stop_attempt=$((stop_attempt + 1)); sleep 1
    done
    if systemctl is-active --quiet "${SERVICE_NAME}" 2>/dev/null; then
        # Nothing replaced yet; the running set is untouched.
        rm -rf "${keep_dir}"
        return 1
    fi
    # Validated COPY, never a move (round 8).
    safe_copy "${INSTALL_DIR}/rmd-panel.prev" \
        "${INSTALL_DIR}/rmd-panel" 0755 || { rollback_failed; return 1; }
    if [ -n "${BACKUP_DIR:-}" ] && [ -d "${BACKUP_DIR}" ] \
        && [ ! -L "${BACKUP_DIR}" ] \
        && [ ! -L "${INSTALL_DIR}/backups" ]; then
        for pair in "config.json:${INSTALL_DIR}/config.json" \
                    "rmd-panel.env:${ENV_FILE}" \
                    "default-node.desired:${INSTALL_DIR}/default-node.desired" \
                    "tls-mode.desired:${INSTALL_DIR}/tls-mode.desired" \
                    "tls-mode.current:${INSTALL_DIR}/tls-mode.current"; do
            src="${BACKUP_DIR}/${pair%%:*}"
            if [ -f "${src}" ] && [ ! -L "${src}" ]; then
                safe_copy "${src}" "${pair#*:}" 0600 \
                    || { rollback_failed; return 1; }
            elif [ "${pair%%:*}" = "default-node.desired" ] \
                || [ "${pair%%:*}" = "tls-mode.desired" ] \
                || [ "${pair%%:*}" = "tls-mode.current" ]; then
                rm -f "${pair#*:}"
            fi
        done
        chown "${SERVICE_USER}:${SERVICE_USER}" \
            "${INSTALL_DIR}/config.json" \
            "${INSTALL_DIR}/default-node.desired" \
            "${INSTALL_DIR}/tls-mode.desired" \
            "${INSTALL_DIR}/tls-mode.current" 2>/dev/null || true
    fi
    if [ -f "${PREV_UNIT_FILE}" ] && [ ! -L "${PREV_UNIT_FILE}" ]; then
        cp -f "${PREV_UNIT_FILE}" "${UNIT_FILE}.new" \
            && chmod 0644 "${UNIT_FILE}.new" \
            && atomic_replace "${UNIT_FILE}.new" "${UNIT_FILE}" \
            || { rollback_failed; return 1; }
    fi
    systemctl daemon-reload >/dev/null 2>&1 || true
    enable_or_warn "${SERVICE_NAME}"
    systemctl restart "${SERVICE_NAME}" >/dev/null 2>&1 \
        || { rollback_failed; return 1; }
    panel_health_check "${prev_version}" \
        || { rollback_failed; return 1; }
    rm -rf "${keep_dir}"
    HAD_PREV_BINARY=1 SYNC_TARGET_VERSION="${prev_version}" \
        SYNC_FAILED_VERSION="${from_version}" sync_update_state \
        || warn "پنل به نسخهٔ قبلی برگشت و سالم است، ولی همگام‌سازی .update-state.json ناموفق بود؛ برگشت بعدی از داخل پنل ممکن است رد شود."
    return 0
}

# Root update helper for in-panel update/rollback. The daemon
# runs as the unprivileged rmd-panel user and can only drop a
# request file ({action, tag}) in INSTALL_DIR; this root-owned
# helper (watched by a systemd .path unit, also run at boot so a
# request left by a power cut is applied) validates the tag,
# downloads the OFFICIAL installer for exactly that tag, verifies
# it against the release SHA256SUMS.txt and runs it as root.
# Rollback swaps in the checksum-verified .prev binary. Nothing
# in the request file is ever evaluated or used as a path/URL.
write_update_helper() {
    install -d -o root -g "${SERVICE_USER}" -m 0750 "${ENV_DIR}"
    cat > "${UPDATE_HELPER_FILE}.new" <<'HELPER'
#!/bin/bash
# RMD PANEL root update helper — see install-rmd-panel.sh.
set -u
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
INSTALL_DIR=/opt/rmd-panel
ENV_DIR=/etc/rmd-panel
REQUEST="${INSTALL_DIR}/.update-request.json"
PROCESSING="${ENV_DIR}/.update-request.processing"
QUEUED="${ENV_DIR}/.update-request.queued"
OPERATION="${INSTALL_DIR}/.update-operation.json"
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
# Shared per-install lock with installer/CLI/restore.
secure_lock_open 9 /run/lock/rmd-panel-install.lock root || {
    echo "rmd-panel update helper: install lock file is unsafe (symlink, wrong owner/permissions or unwritable); refusing to continue without a lock" >&2
    exit 1
}
# Time budget (round 18, worst case): the unit's
# TimeoutStartSec=3600 must cover flock wait 900 + installer/
# sums downloads 120+120 + the installer run, whose binary
# download is capped by the shared deadline below minus its
# 900s swap/health/rollback reserve + tail. The old 1800s unit
# timeout was below that sum (flock 900 + downloads 600 alone
# nearly filled it, and the installer's download retries had a
# multi-hour worst case), so systemd SIGTERMed/SIGKILLed the
# helper mid-install. HELPER_DEADLINE is start+3300 (300s tail
# margin inside the unit timeout); every phase below caps
# itself by the time left to it. TimeoutStopSec=900 pays for
# the rollback tail when systemd stops the helper.
HELPER_DEADLINE=$(( $(date +%s) + 3300 ))
flock -w 900 9 || exit 1
# RESUMED=1 when this run re-claims an orphaned .processing
# left by a killed helper (round 18): the operation may already
# have landed (binary swapped, health not yet recorded), so the
# update/rollback paths health-check and complete or roll back
# instead of refusing the replay as not-newer/not-older.
RESUMED=0
# Resume an orphaned claim (round 12): this helper holds the
# install lock, so a .processing file here can only belong to a
# helper that was killed after claiming (SIGKILL, power cut,
# systemd stop) -- no live helper owns it. It used to be
# abandoned forever: the watcher only sees REQUEST, so the
# claimed update/rollback silently never ran and the operation
# guard blocked retries for its whole window. Put the claimed
# request back and run it now (the path unit also watches
# PROCESSING, and the service runs at boot, so a killed helper
# is re-triggered without a new request). A newer REQUEST that
# arrived meanwhile queues behind it in the root-only dir and
# is restored when this run ends; a queued request older than
# a fresh REQUEST runs first (swap).
# Spill slots (round 13): PROCESSING (orphaned claim) +
# QUEUED + a fresh REQUEST can all exist at once. The old
# shape then claimed REQUEST over PROCESSING, silently
# destroying the orphaned request. Extra requests now park
# in unique spill files in the root-only dir, in arrival
# order, and restore_queued promotes QUEUED then the
# oldest spill -- no request is ever overwritten.
spill_request() { # move REQUEST to the next free spill slot
    local n=1 slot
    while [ "${n}" -le 16 ]; do
        slot="${ENV_DIR}/.update-request.queued.${n}"
        if [ ! -e "${slot}" ] && [ ! -L "${slot}" ]; then
            mv -f "${REQUEST}" "${slot}" && return 0
            return 1
        fi
        n=$((n + 1))
    done
    return 1
}
restore_queued() {
    if [ ! -e "${REQUEST}" ] && [ -f "${QUEUED}" ] && [ ! -L "${QUEUED}" ]; then
        mv -f "${QUEUED}" "${REQUEST}" 2>/dev/null || true
    fi
    if [ ! -e "${QUEUED}" ]; then
        local n=1 slot
        while [ "${n}" -le 16 ]; do
            slot="${ENV_DIR}/.update-request.queued.${n}"
            if [ -f "${slot}" ] && [ ! -L "${slot}" ]; then
                mv -f "${slot}" "${QUEUED}" 2>/dev/null || true
                break
            fi
            n=$((n + 1))
        done
    fi
    # If REQUEST is still absent (QUEUED was empty), promote
    # the spill that just became QUEUED in the same pass.
    if [ ! -e "${REQUEST}" ] && [ -f "${QUEUED}" ] && [ ! -L "${QUEUED}" ]; then
        mv -f "${QUEUED}" "${REQUEST}" 2>/dev/null || true
        restore_queued_spill_only
    fi
}
restore_queued_spill_only() {
    if [ ! -e "${QUEUED}" ]; then
        local n=1 slot
        while [ "${n}" -le 16 ]; do
            slot="${ENV_DIR}/.update-request.queued.${n}"
            if [ -f "${slot}" ] && [ ! -L "${slot}" ]; then
                mv -f "${slot}" "${QUEUED}" 2>/dev/null || true
                break
            fi
            n=$((n + 1))
        done
    fi
}
if [ -f "${PROCESSING}" ] && [ ! -L "${PROCESSING}" ]; then
    if [ -f "${REQUEST}" ] && [ ! -L "${REQUEST}" ]; then
        if [ ! -e "${QUEUED}" ]; then
            mv -f "${REQUEST}" "${QUEUED}" 2>/dev/null || true
        else
            spill_request || {
                echo "rmd-panel update helper: request queue is full; nothing was overwritten" >&2
                exit 1
            }
        fi
    fi
    if [ ! -e "${REQUEST}" ]; then
        echo "rmd-panel update helper: resuming claimed request left by an interrupted helper" >&2
        RESUMED=1
        mv -f "${PROCESSING}" "${REQUEST}" || exit 1
    fi
elif [ -f "${QUEUED}" ] && [ ! -L "${QUEUED}" ]; then
    if [ -f "${REQUEST}" ] && [ ! -L "${REQUEST}" ]; then
        # Older QUEUED runs first; the fresh REQUEST parks
        # in a unique spill slot (never a fixed .swap name
        # a leftover could be overwritten through).
        spill_request \
            && mv -f "${QUEUED}" "${REQUEST}" 2>/dev/null || true
    elif [ ! -e "${REQUEST}" ]; then
        mv -f "${QUEUED}" "${REQUEST}" || exit 1
    fi
fi
# A symlinked/non-regular claim or request can never be run,
# and the path unit would re-trigger this helper forever on
# its mere existence: drop the link itself (never its target).
[ -L "${PROCESSING}" ] && rm -f "${PROCESSING}"
[ -L "${REQUEST}" ] && rm -f "${REQUEST}"
if [ ! -f "${REQUEST}" ]; then
    restore_queued
    exit 0
fi
# Claim atomically into the root-only dir: after this the
# unprivileged daemon cannot change what will be executed.
if [ -e "${PROCESSING}" ] || [ -L "${PROCESSING}" ]; then
    # A claim appeared meanwhile: park this request in the
    # queue instead of overwriting the claim (round 13).
    if [ ! -e "${QUEUED}" ]; then
        mv -f "${REQUEST}" "${QUEUED}" 2>/dev/null || true
    else
        spill_request || true
    fi
    exit 0
fi
mv -f "${REQUEST}" "${PROCESSING}" || exit 0
chmod 0600 "${PROCESSING}"
# Guard ownership (round 11): only the exact guard record
# present at claim time is lifted at the end; a guard a new
# operation created meanwhile is never deleted here.
OPERATION_SNAPSHOT=""
if [ -f "${OPERATION}" ] && [ ! -L "${OPERATION}" ]; then
    OPERATION_SNAPSHOT="$(cat "${OPERATION}" 2>/dev/null || true)"
fi
# Round 48: guard identity is its id (heartbeat rewrites
# change the bytes); legacy records without an id keep the
# exact-bytes compare and receive no heartbeat rewrite.
operation_field() { # <json> <field>
    printf '%s' "$1" | sed -n "s/.*\"$2\"[[:space:]]*:[[:space:]]*\"\([A-Za-z0-9._-]*\)\".*/\1/p" | head -n 1
}
operation_num() { # <json> <field>
    printf '%s' "$1" | sed -n "s/.*\"$2\"[[:space:]]*:[[:space:]]*\([0-9][0-9]*\).*/\1/p" | head -n 1
}
OPERATION_ID="$(operation_field "${OPERATION_SNAPSHOT}" id)"
clear_operation() {
    [ -n "${OPERATION_SNAPSHOT}" ] || return 0
    # Compare-delete under the SAME flock the daemon takes
    # for guard acquire (round 13): without it the daemon
    # could replace the guard between read and rm and this
    # helper would delete the new operation's guard.
    (
        secure_lock_open 8 "${INSTALL_DIR}/.update-operation.lock" any || exit 0
        flock -w 30 8 || exit 0
        current=""
        if [ -f "${OPERATION}" ] && [ ! -L "${OPERATION}" ]; then
            current="$(cat "${OPERATION}" 2>/dev/null || true)"
        fi
        if [ -n "${OPERATION_ID}" ]; then
            if [ "$(operation_field "${current}" id)" = "${OPERATION_ID}" ]; then
                rm -f "${OPERATION}"
            fi
        elif [ "${current}" = "${OPERATION_SNAPSHOT}" ]; then
            rm -f "${OPERATION}"
        fi
    )
    OPERATION_SNAPSHOT=""
    OPERATION_ID=""
}
# operation_heartbeat <phase>: phase + heartbeat touch under
# the guard flock for exactly this operation id. The wait-loop
# touch (installing) never overwrites an installer-owned
# phase (installing/health-check/rolling-back recorded by the
# installer itself). Best-effort; never fails the operation.
operation_heartbeat() {
    [ -n "${OPERATION_ID}" ] || return 0
    case "$1" in *[!a-z-]*) return 0 ;; esac
    (
        secure_lock_open 8 "${INSTALL_DIR}/.update-operation.lock" any || exit 0
        flock -w 30 8 || exit 0
        [ -f "${OPERATION}" ] && [ ! -L "${OPERATION}" ] || exit 0
        current="$(cat "${OPERATION}" 2>/dev/null || true)"
        [ "$(operation_field "${current}" id)" = "${OPERATION_ID}" ] || exit 0
        if [ "$1" = "installing" ]; then
            case "$(operation_field "${current}" phase)" in
                health-check|rolling-back) exit 0 ;;
            esac
        fi
        op_action="$(operation_field "${current}" action)"
        case "${op_action}" in update|rollback|installer|snapshot) : ;; *) exit 0 ;; esac
        op_tag="$(operation_field "${current}" tag)"
        case "${op_tag}" in *[!A-Za-z0-9.-]*) op_tag="" ;; esac
        op_started="$(operation_num "${current}" started_at)"
        case "${op_started}" in ''|*[!0-9]*) op_started="$(date +%s)" ;; esac
        tmp="$(mktemp "${INSTALL_DIR}/.update-operation.XXXXXX" 2>/dev/null || true)"
        [ -n "${tmp}" ] || exit 0
        if printf '{"id":"%s","action":"%s","tag":"%s","phase":"%s","started_at":%s,"updated_at":%s,"heartbeat":true,"pid":%s}\n' \
            "${OPERATION_ID}" "${op_action}" "${op_tag}" "$1" \
            "${op_started}" "$(date +%s)" "$$" > "${tmp}"; then
            chmod 0644 "${tmp}" 2>/dev/null || true
            atomic_replace "${tmp}" "${OPERATION}" 2>/dev/null || rm -f "${tmp}"
        else
            rm -f "${tmp}"
        fi
    )
    return 0
}
action="$(sed -n 's/.*"action"[[:space:]]*:[[:space:]]*"\([a-z]*\)".*/\1/p' "${PROCESSING}" | head -n 1)"
tag="$(sed -n 's/.*"tag"[[:space:]]*:[[:space:]]*"\([A-Za-z0-9.-]*\)".*/\1/p' "${PROCESSING}" | head -n 1)"
fail() {
    echo "rmd-panel update helper: $*" >&2
    mv -f "${PROCESSING}" "${ENV_DIR}/.update-request.failed" 2>/dev/null || true
    # Operation ended (failed): lift exactly this
    # operation's guard so a retry is not blocked.
    clear_operation
    restore_queued
    exit 1
}
# Request expiry + anti-downgrade (round 15): requested_at was
# written by the daemon but never read, so a queued/spilled
# request surviving an uninstall/reinstall (or a replayed old
# request) could downgrade the panel long after it was asked
# for. Requests live 24 hours (queued behind one operation is
# minutes; a boot resume after a power cut is same-day), a
# missing/future timestamp is invalid, and an update tag must
# be strictly newer than the running binary.
request_size="$(stat -c %s "${PROCESSING}" 2>/dev/null || echo 0)"
case "${request_size}" in ''|*[!0-9]*) request_size=0 ;; esac
[ "${request_size}" -le 65536 ] \
    || fail "update request is oversized; refusing it"
requested_at="$(sed -n 's/.*"requested_at"[[:space:]]*:[[:space:]]*\([0-9][0-9]*\).*/\1/p' "${PROCESSING}" | head -n 1)"
case "${requested_at}" in
    ''|*[!0-9]*)
        fail "update request has no valid requested_at; refusing to replay it (ask for the update again from the panel)" ;;
esac
request_now="$(date +%s)"
if [ "${requested_at}" -gt $((request_now + 3600)) ]; then
    fail "update request requested_at is in the future; refusing it"
fi
if [ $((request_now - requested_at)) -gt 86400 ]; then
    fail "update request expired (older than 24 hours); refusing to replay it (ask for the update again from the panel)"
fi
# version_newer <a> <b>: true iff a is strictly newer than b
# (vX.Y.Z with optional -prerelease; release > prerelease).
version_newer() {
    local a="${1#v}" b="${2#v}" a_core b_core a_pre="" b_pre=""
    a_core="${a%%-*}"; b_core="${b%%-*}"
    case "${a}" in *-*) a_pre="${a#*-}" ;; esac
    case "${b}" in *-*) b_pre="${b#*-}" ;; esac
    local -a a_parts b_parts a_pre_parts b_pre_parts
    local IFS=.
    # shellcheck disable=SC2206
    a_parts=(${a_core}); b_parts=(${b_core})
    local i x y
    for i in 0 1 2; do
        x="${a_parts[$i]:-0}"; y="${b_parts[$i]:-0}"
        case "${x}" in ''|*[!0-9]*) return 1 ;; esac
        case "${y}" in ''|*[!0-9]*) return 1 ;; esac
        [ $((10#${x})) -gt $((10#${y})) ] && return 0
        [ $((10#${x})) -lt $((10#${y})) ] && return 1
    done
    if [ -z "${a_pre}" ] && [ -n "${b_pre}" ]; then return 0; fi
    if [ -n "${a_pre}" ] && [ -z "${b_pre}" ]; then return 1; fi
    if [ -z "${a_pre}" ] && [ -z "${b_pre}" ]; then return 1; fi
    # shellcheck disable=SC2206
    a_pre_parts=(${a_pre}); b_pre_parts=(${b_pre})
    local n="${#a_pre_parts[@]}"
    [ "${#b_pre_parts[@]}" -gt "${n}" ] && n="${#b_pre_parts[@]}"
    for ((i = 0; i < n; i++)); do
        x="${a_pre_parts[$i]:-}"; y="${b_pre_parts[$i]:-}"
        [ "${x}" = "${y}" ] && continue
        [ -z "${x}" ] && return 1
        [ -z "${y}" ] && return 0
        case "${x}" in *[!0-9]*) : ;; *)
            case "${y}" in *[!0-9]*) : ;; *)
                [ $((10#${x})) -gt $((10#${y})) ] && return 0
                return 1 ;;
            esac ;;
        esac
        [ "${x}" \> "${y}" ] && return 0
        return 1
    done
    return 1
}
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
    mv -f "$1" "$2" || return 1
    fsync_path "$(dirname "$2")"
}
# Control-socket settings: "<db_port> <admin_path>".
control_settings() {
    local sock="/run/whiteprivatedns/control.sock"
    [ -S "${sock}" ] || return 0
    command -v python3 >/dev/null 2>&1 || return 0
    python3 - <<'PYEOF' 2>/dev/null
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
}
admin_path() {
    local settings admin=""
    settings="$(control_settings)"
    admin="${settings#* }"
    [ "${admin}" != "${settings}" ] || admin=""
    if [ -z "${admin}" ] && [ -f "${INSTALL_DIR}/admin-path.txt" ]; then
        admin="$(head -n 1 "${INSTALL_DIR}/admin-path.txt" 2>/dev/null | tr -d '[:space:]')"
    fi
    if [ -z "${admin}" ]; then
        admin="$(journalctl -u rmd-panel --no-pager -n 300 2>/dev/null \
            | grep -oE '/[0-9a-f]{16}/(dash|ui)/' | tail -n 1 | cut -d/ -f2 || true)"
    fi
    case "${admin}" in *[!0-9a-f]*|"") return 0 ;; esac
    [ "${#admin}" -eq 16 ] && printf '%s' "${admin}"
}
listener_owner_ok() { # listener_owner_ok <port>
    local port="$1" main_pid="" line pid=""
    command -v ss >/dev/null 2>&1 || return 0
    main_pid="$(systemctl show rmd-panel --property=MainPID --value 2>/dev/null || true)"
    case "${main_pid}" in ''|*[!0-9]*|0) return 0 ;; esac
    line="$(ss -tlnp 2>/dev/null | grep -E "[:.]${port}[[:space:]]" | head -n 1 || true)"
    [ -n "${line}" ] || return 0
    pid="$(printf '%s' "${line}" | grep -oE 'pid=[0-9]+' | head -n 1 | cut -d= -f2 || true)"
    [ -n "${pid}" ] || return 0
    [ "${pid}" = "${main_pid}" ]
}
identity_probe() { # identity_probe <port> <admin_path> <expected_version>
    local port="$1" admin="$2" expected="${3:-}"
    [ -n "${port}" ] && [ -n "${admin}" ] || return 1
    command -v curl >/dev/null 2>&1 || return 1
    local host scheme out code body version
    for host in 127.0.0.1 "[::1]"; do
        for scheme in https http; do
            out="$(curl -gsk --connect-timeout 2 --max-time 3 \
                -w '\n%{http_code}' \
                "${scheme}://${host}:${port}/${admin}/api/v2/version" \
                2>/dev/null || true)"
            code="$(printf '%s' "${out}" | tail -n 1)"
            [ "${code}" = "200" ] || continue
            body="$(printf '%s' "${out}" | sed '$d')"
            case "${body}" in
                *'"api":"v2"'*|*'"api": "v2"'*) : ;;
                *) continue ;;
            esac
            version="$(printf '%s' "${body}" \
                | grep -oE '"version":\{"version":"[^"]+"' | head -n 1 \
                | sed -n 's/.*:"\([^"]*\)"$/\1/p' || true)"
            if [ -z "${version}" ]; then
                version="$(printf '%s' "${body}" \
                    | grep -oE '"version":"[0-9]+\.[0-9]+\.[0-9]+[^"]*"' \
                    | head -n 1 | sed -n 's/.*:"\([^"]*\)"$/\1/p' || true)"
            fi
            case "${version}" in [0-9]*.[0-9]*.[0-9]*) : ;; *) continue ;; esac
            if [ -n "${expected}" ]; then
                local want="${expected#v}" got="${version#v}"
                want="${want%%-*}"; got="${got%%-*}"
                [ "${got}" = "${want}" ] || continue
            fi
            return 0
        done
    done
    return 1
}
health() { # health [expected_version]
    # Same identity health as the installer: unit active +
    # version endpoint answering the expected version + listener
    # owned by the unit, several consecutive probes, same
    # MainPID. Candidates: config port AND the DB port from the
    # control socket (a port changed in the panel lives in the
    # DB; probing only config declared healthy rollbacks dead —
    # and any foreign/500 answer used to count as healthy).
    local expected="${1:-}"
    local deadline=$(( $(date +%s) + 390 )) inactive=0
    local consecutive=0 last_pid="" config_port settings db_port admin
    config_port="$(sed -n 's/.*"web_port":[[:space:]]*\([0-9]*\).*/\1/p' "${INSTALL_DIR}/config.json" 2>/dev/null | head -n 1)"
    while :; do
        if systemctl is-active --quiet rmd-panel 2>/dev/null; then
            inactive=0
            local main_pid candidates port probe_ok=0
            main_pid="$(systemctl show rmd-panel --property=MainPID --value 2>/dev/null || true)"
            settings="$(control_settings)"
            db_port="${settings%% *}"
            admin="${settings#* }"
            [ "${admin}" != "${settings}" ] || admin=""
            [ -n "${admin}" ] || admin="$(admin_path)"
            candidates="${config_port}"
            if [ -n "${db_port}" ] && [ "${db_port}" != "${config_port}" ]; then
                candidates="${candidates} ${db_port}"
            fi
            for port in ${candidates}; do
                [ -n "${port}" ] || continue
                if identity_probe "${port}" "${admin}" "${expected}" \
                    && listener_owner_ok "${port}"; then
                    probe_ok=1
                    break
                fi
            done
            if [ "${probe_ok}" = "1" ]; then
                if [ -n "${main_pid}" ] && [ "${main_pid}" != "0" ] \
                    && [ -n "${last_pid}" ] && [ "${main_pid}" != "${last_pid}" ]; then
                    consecutive=0
                fi
                last_pid="${main_pid}"
                consecutive=$((consecutive + 1))
                [ "${consecutive}" -ge 3 ] && return 0
                sleep 1
                continue
            fi
            consecutive=0; last_pid=""
        else
            inactive=$((inactive + 1))
            consecutive=0; last_pid=""
            [ "${inactive}" -ge 15 ] && return 1
        fi
        if systemctl is-failed --quiet rmd-panel 2>/dev/null; then
            return 1
        fi
        [ "$(date +%s)" -ge "${deadline}" ] && return 1
        sleep 2
    done
}
binary_version_as_service() { # <path>: never execute a
    # service-writable binary as root (round 11).
    [ -f "$1" ] && [ ! -L "$1" ] || return 0
    command -v timeout >/dev/null 2>&1 || return 0
    if command -v runuser >/dev/null 2>&1 && id rmd-panel >/dev/null 2>&1; then
        runuser -u rmd-panel -- timeout 5 "$1" -version 2>/dev/null \
            | grep -oE 'v[0-9]+\.[0-9]+\.[0-9]+' | head -n 1 || true
    fi
}
restore_file() { # restore_file <src> <dest> <mode>
    # mktemp + rename: a symlink planted at the destination or
    # at a predictable temp name in the service-writable
    # install dir must not redirect this root copy.
    [ -f "$1" ] && [ ! -L "$1" ] || return 1
    local tmp
    tmp="$(mktemp "$(dirname "$2")/.restore.XXXXXX")" || return 1
    cp -f "$1" "${tmp}" || { rm -f "${tmp}"; return 1; }
    cmp -s "$1" "${tmp}" || { rm -f "${tmp}"; return 1; }
    chmod "$3" "${tmp}"
    atomic_replace "${tmp}" "$2"
}
# do_rollback: the full rollback set swap + health + rescue.
# A function (round 18) so a resumed update whose new binary is
# already in place but unhealthy rolls back through exactly the
# same path as a rollback request.
do_rollback() {
    operation_heartbeat rolling-back
    # A systemd stop during the swap/health/rescue must not
    # strand a half-swapped set: ignore TERM and finish inside
    # TimeoutStopSec (health 390 + rescue stop/health ~405).
    trap '' TERM INT
    prev="${INSTALL_DIR}/rmd-panel.prev"
    bin="${INSTALL_DIR}/rmd-panel"
    [ -f "${prev}" ] && [ ! -L "${prev}" ] \
        || fail "no previous binary stored for rollback"
    magic="$(od -An -N4 -tx1 "${prev}" | tr -d ' \n')"
    [ "${magic}" = "7f454c46" ] || fail "previous binary is not an ELF binary"
    # Root pin only (round 11): the state-file checksum is
    # service-writable and forgeable together with .prev.
    # No pin (legacy snapshot) = no rollback until one
    # installer update re-pins it.
    pin_file="${ENV_DIR}/rmd-panel.prev.pin"
    want=""
    prev_version=""
    if [ -f "${pin_file}" ] && [ ! -L "${pin_file}" ]; then
        want="$(awk '{print $1}' "${pin_file}" 2>/dev/null | head -n 1)"
        prev_version="$(awk '{print $2}' "${pin_file}" 2>/dev/null | head -n 1)"
    fi
    case "${want}" in *[!0-9a-f]*|"")
        fail "previous binary has no root checksum pin; run the panel installer update once to pin it, then retry rollback" ;;
    esac
    [ "${#want}" -eq 64 ] \
        || fail "previous binary root checksum pin is invalid; refusing rollback"
    got="$(sha256sum "${prev}" | awk '{print $1}')"
    [ "${got}" = "${want}" ] \
        || fail "previous binary does not match the root checksum pin; refusing rollback"
    case "${prev_version}" in
        v[0-9]*.[0-9]*.[0-9]*) : ;;
        *) prev_version="" ;;
    esac
    current_version="$(binary_version_as_service "${bin}")"
    [ -n "${current_version}" ] \
        || current_version="$(sed -n 's/.*"target_version"[[:space:]]*:[[:space:]]*"\(v[0-9][0-9.]*\)".*/\1/p' "${INSTALL_DIR}/.update-state.json" 2>/dev/null | head -n 1)"
    # Rollback replay guard (round 15): the previous binary
    # must be strictly older than what is running now. A
    # replayed rollback after it already landed (current ==
    # prev) or after a later update must not restart the panel
    # onto the old set again.
    ROLLBACK_ALREADY_APPLIED=0
    if [ -n "${prev_version}" ]; then
        case "${current_version}" in
            v[0-9]*.[0-9]*.[0-9]*) : ;;
            *) fail "cannot verify the running panel version; refusing the rollback request (run the panel installer manually)" ;;
        esac
        if ! version_newer "${current_version}" "${prev_version}"; then
            # Round 18 resume: a helper killed after the rollback
            # swap (before the health verdict / state sync)
            # leaves current == prev. Refusing that as a replay
            # stranded a possibly stopped panel. Skip the swap,
            # health-check what is in place, complete on healthy
            # and rescue from the orphaned pre-rollback snapshot
            # on unhealthy (below).
            if [ "${RESUMED}" = "1" ] \
                && [ "${current_version}" = "${prev_version}" ]; then
                ROLLBACK_ALREADY_APPLIED=1
                echo "rmd-panel update helper: resumed rollback ${prev_version} already in place; health-checking it" >&2
            else
                fail "rollback target ${prev_version} is not older than running ${current_version}; rollback replay refused"
            fi
        fi
    fi
    # Full rollback set: binary + config/env/default-node marker
    # from the pre-update backup the installer recorded in the
    # state file + the previous unit. Binary-only rollback booted
    # the old binary on the new config/env/unit (and probed only
    # the config port, not the DB port).
    backup_dir="$(sed -n 's/.*"backup_dir"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "${INSTALL_DIR}/.update-state.json" 2>/dev/null | head -n 1)"
    # Canonical containment (round 10): the prefix case alone
    # accepted ".../backups/pre-update-../../evil" -- the glob
    # tail crosses slashes -- so this root helper restored
    # config/env from an attacker-chosen directory. The name
    # must be ONE component under backups/, and its realpath
    # must sit directly inside the realpath of backups/ (no
    # symlink component anywhere on the way).
    case "${backup_dir}" in
        "${INSTALL_DIR}/backups/pre-update-"*)
            backup_name="${backup_dir#"${INSTALL_DIR}/backups/"}"
            case "${backup_name}" in
                */*|*..*|""|*[!A-Za-z0-9._-]*) backup_dir="" ;;
            esac ;;
        *) backup_dir="" ;;
    esac
    if [ -n "${backup_dir}" ]; then
        if [ ! -d "${backup_dir}" ] || [ -L "${backup_dir}" ] \
            || [ -L "${INSTALL_DIR}/backups" ] \
            || [ ! -d "${INSTALL_DIR}/backups" ]; then
            backup_dir=""
        else
            backups_real="$(readlink -f "${INSTALL_DIR}/backups" 2>/dev/null || true)"
            backup_real="$(readlink -f "${backup_dir}" 2>/dev/null || true)"
            case "${backup_real}" in
                "${backups_real}/pre-update-"*)
                    backup_tail="${backup_real#"${backups_real}/"}"
                    case "${backup_tail}" in
                        */*) backup_dir="" ;;
                        *) backup_dir="${backup_real}" ;;
                    esac ;;
                *) backup_dir="" ;;
            esac
        fi
    fi
    keep_dir=""
    if [ "${ROLLBACK_ALREADY_APPLIED}" = "1" ]; then
        # The rescue set is the orphaned snapshot the killed
        # helper took before its swap (newest .pre-rollback.*
        # holding a binary). Its binary version is the version
        # rolled back FROM, for the rescue health verdict.
        for cand in $(ls -dt "${ENV_DIR}"/.pre-rollback.* 2>/dev/null); do
            if [ -d "${cand}" ] && [ ! -L "${cand}" ] \
                && [ -f "${cand}/rmd-panel" ] && [ ! -L "${cand}/rmd-panel" ]; then
                keep_dir="${cand}"
                break
            fi
        done
        if [ -n "${keep_dir}" ]; then
            keep_version="$(binary_version_as_service "${keep_dir}/rmd-panel")"
            case "${keep_version}" in
                v[0-9]*.[0-9]*.[0-9]*) current_version="${keep_version}" ;;
            esac
        fi
    else
        keep_dir="$(mktemp -d "${ENV_DIR}/.pre-rollback.XXXXXX")" \
            || fail "mktemp failed"
        chmod 0700 "${keep_dir}"
        # Snapshot the CURRENT set first so an unhealthy rollback can
        # restore exactly what was running.
        cp -f "${bin}" "${keep_dir}/rmd-panel" && chmod 0755 "${keep_dir}/rmd-panel" \
            || { rm -rf "${keep_dir}"; fail "could not snapshot current binary"; }
        for pair in "config.json:${INSTALL_DIR}/config.json" \
                    "rmd-panel.env:${ENV_DIR}/rmd-panel.env" \
                    "default-node.desired:${INSTALL_DIR}/default-node.desired" \
                    "tls-mode.desired:${INSTALL_DIR}/tls-mode.desired" \
                    "tls-mode.current:${INSTALL_DIR}/tls-mode.current" \
                    "rmd-panel.service:/etc/systemd/system/rmd-panel.service"; do
            src="${pair#*:}"
            if [ -f "${src}" ] && [ ! -L "${src}" ]; then
                cp -f "${src}" "${keep_dir}/${pair%%:*}" \
                    || { rm -rf "${keep_dir}"; fail "could not snapshot current ${pair%%:*}"; }
            fi
        done
    fi
    # Rescue (round 11): any failure after the stop restores
    # the set that was running and restarts it. keep_dir is
    # deleted only after a healthy rescue; if the rescue
    # itself fails the snapshot stays and its path is
    # reported -- the old code deleted it on the way out,
    # leaving a stopped panel, a half-swapped set and no
    # recovery copy.
    rescue_keep() {
        if [ -z "${keep_dir}" ] || [ ! -d "${keep_dir}" ]; then
            fail "$1; no rescue snapshot is available, manual recovery needed (the previous binary is in place at ${bin}; check systemctl status rmd-panel)"
        fi
        echo "rmd-panel update helper: $1; restoring the set that was running" >&2
        systemctl stop rmd-panel >/dev/null 2>&1 || true
        local attempt=0 ok=1
        while systemctl is-active --quiet rmd-panel 2>/dev/null \
            && [ "${attempt}" -lt 15 ]; do
            attempt=$((attempt + 1)); sleep 1
        done
        if systemctl is-active --quiet rmd-panel 2>/dev/null; then
            fail "$1; service did not stop; manual recovery set kept at ${keep_dir}"
        fi
        restore_file "${keep_dir}/rmd-panel" "${bin}" 0755 || ok=0
        restore_file "${keep_dir}/config.json" "${INSTALL_DIR}/config.json" 0600 || ok=0
        chown rmd-panel:rmd-panel "${INSTALL_DIR}/config.json" 2>/dev/null || true
        restore_file "${keep_dir}/rmd-panel.env" "${ENV_DIR}/rmd-panel.env" 0600 || ok=0
        if [ -f "${keep_dir}/default-node.desired" ]; then
            restore_file "${keep_dir}/default-node.desired" \
                "${INSTALL_DIR}/default-node.desired" 0600 || ok=0
            chown rmd-panel:rmd-panel "${INSTALL_DIR}/default-node.desired" 2>/dev/null || true
        else
            rm -f "${INSTALL_DIR}/default-node.desired"
        fi
        for marker_name in tls-mode.desired tls-mode.current; do
            if [ -f "${keep_dir}/${marker_name}" ]; then
                restore_file "${keep_dir}/${marker_name}" \
                    "${INSTALL_DIR}/${marker_name}" 0600 || ok=0
                chown rmd-panel:rmd-panel "${INSTALL_DIR}/${marker_name}" 2>/dev/null || true
            else
                rm -f "${INSTALL_DIR}/${marker_name}"
            fi
        done
        if [ -f "${keep_dir}/rmd-panel.service" ]; then
            restore_file "${keep_dir}/rmd-panel.service" \
                /etc/systemd/system/rmd-panel.service 0644 || ok=0
        fi
        systemctl daemon-reload >/dev/null 2>&1 || true
        systemctl restart rmd-panel >/dev/null 2>&1 || ok=0
        if [ "${ok}" = "1" ] && health "${current_version}"; then
            rm -rf "${keep_dir}"
            fail "$1; restored the previous running set"
        fi
        fail "$1; rescue incomplete; manual recovery set kept at ${keep_dir}"
    }
    if [ "${ROLLBACK_ALREADY_APPLIED}" != "1" ]; then
    staged="$(mktemp "${INSTALL_DIR}/.rollback.XXXXXX")" || { rm -rf "${keep_dir}"; fail "mktemp failed"; }
    cp -f "${prev}" "${staged}" && chmod 0755 "${staged}" \
        || { rm -f "${staged}"; rm -rf "${keep_dir}"; fail "could not stage previous binary"; }
    got="$(sha256sum "${staged}" | awk '{print $1}')"
    [ "${got}" = "${want}" ] \
        || { rm -f "${staged}"; rm -rf "${keep_dir}"; fail "staged rollback binary checksum mismatch"; }
    systemctl stop rmd-panel >/dev/null 2>&1 || true
    stop_attempt=0
    while systemctl is-active --quiet rmd-panel 2>/dev/null \
        && [ "${stop_attempt}" -lt 15 ]; do
        stop_attempt=$((stop_attempt + 1)); sleep 1
    done
    # Prove the stop (round 10): replacing the binary under a
    # process that ignored stop left the OLD process serving
    # while health probed it as the rolled-back version (and
    # config/env were swapped under it). Nothing has been
    # replaced yet, so abort with the running set untouched.
    if systemctl is-active --quiet rmd-panel 2>/dev/null; then
        rm -f "${staged}"; rm -rf "${keep_dir}"
        fail "panel service did not stop; rollback aborted, running version untouched"
    fi
    atomic_replace "${staged}" "${bin}" \
        || rescue_keep "could not install previous binary"
    if [ -n "${backup_dir}" ]; then
        restore_file "${backup_dir}/config.json" "${INSTALL_DIR}/config.json" 0600 \
            || rescue_keep "could not restore pre-update config.json"
        chown rmd-panel:rmd-panel "${INSTALL_DIR}/config.json" 2>/dev/null || true
        restore_file "${backup_dir}/rmd-panel.env" "${ENV_DIR}/rmd-panel.env" 0600 \
            || rescue_keep "could not restore pre-update env"
        if [ -f "${backup_dir}/default-node.desired" ]; then
            restore_file "${backup_dir}/default-node.desired" \
                "${INSTALL_DIR}/default-node.desired" 0600 \
                || rescue_keep "could not restore default-node marker"
            chown rmd-panel:rmd-panel "${INSTALL_DIR}/default-node.desired" 2>/dev/null || true
        else
            rm -f "${INSTALL_DIR}/default-node.desired"
        fi
        for marker_name in tls-mode.desired tls-mode.current; do
            if [ -f "${backup_dir}/${marker_name}" ]; then
                restore_file "${backup_dir}/${marker_name}" \
                    "${INSTALL_DIR}/${marker_name}" 0600 \
                    || rescue_keep "could not restore ${marker_name}"
                chown rmd-panel:rmd-panel "${INSTALL_DIR}/${marker_name}" 2>/dev/null || true
            else
                rm -f "${INSTALL_DIR}/${marker_name}"
            fi
        done
    fi
    if [ -f "${ENV_DIR}/rmd-panel.unit.prev" ] \
        && [ ! -L "${ENV_DIR}/rmd-panel.unit.prev" ]; then
        restore_file "${ENV_DIR}/rmd-panel.unit.prev" \
            /etc/systemd/system/rmd-panel.service 0644 \
            || rescue_keep "could not restore previous unit"
        systemctl daemon-reload >/dev/null 2>&1 || true
    fi
    fi
    systemctl restart rmd-panel >/dev/null 2>&1 || true
    if health "${prev_version}"; then
        # Sync .update-state.json with the preserved .prev (the
        # staged copy above never consumed it) and the version
        # now running; failed_version is the one rolled back
        # from, so auto-update does not retry it silently.
        prev_sha="$(sha256sum "${prev}" | awk '{print $1}')"
        if [ "${#prev_sha}" -eq 64 ]; then
            state_tmp="$(mktemp "${INSTALL_DIR}/.update-state.XXXXXX" 2>/dev/null || true)"
            if [ -n "${state_tmp}" ] && {
                printf '{"previous_version":"%s","target_version":"%s","started_at":%s,"previous_sha256":"%s","backup_dir":"%s","failed_version":"%s"}\n' \
                    "${prev_version}" "${prev_version}" "$(date +%s)" \
                    "${prev_sha}" "${backup_dir}" "${current_version}"
            } > "${state_tmp}"; then
                chmod 0600 "${state_tmp}"
                chown rmd-panel:rmd-panel "${state_tmp}" 2>/dev/null || true
                atomic_replace "${state_tmp}" "${INSTALL_DIR}/.update-state.json" || true
            else
                rm -f "${state_tmp}"
            fi
        fi
        rm -rf "${keep_dir}"
        rm -f "${PROCESSING}"
        clear_operation
        restore_queued
        exit 0
    fi
    rescue_keep "rollback did not become healthy"
}

case "${action}" in
update)
    # Exact release-tag shape (mirrors the daemon's tagRe): the
    # tag becomes a URL path segment, so nothing looser is safe.
    if ! printf '%s' "${tag}" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9][A-Za-z0-9.-]*)?$'; then
        fail "invalid update tag in request"
    fi
    current_version="$(binary_version_as_service "${INSTALL_DIR}/rmd-panel")"
    case "${current_version}" in
        v[0-9]*.[0-9]*.[0-9]*) : ;;
        *) fail "cannot verify the running panel version; refusing the update request (run the panel installer manually)" ;;
    esac
    if ! version_newer "${tag}" "${current_version}"; then
        # Round 18 resume: a helper killed after the installer
        # swapped the binary (but before recording success)
        # leaves current == tag. Refusing that as a replay left
        # a possibly stopped/unhealthy panel with the operation
        # guard lifted and no health verdict. Health-check the
        # landed version: healthy completes the operation,
        # unhealthy rolls back to the pinned .prev set.
        if [ "${RESUMED}" = "1" ] && [ "${current_version}" = "${tag}" ]; then
            echo "rmd-panel update helper: resumed update ${tag} already in place; health-checking it" >&2
            if health "${tag}" \
                || { systemctl restart rmd-panel >/dev/null 2>&1; health "${tag}"; }; then
                rm -f "${PROCESSING}"
                clear_operation
                restore_queued
                exit 0
            fi
            echo "rmd-panel update helper: resumed update ${tag} is not healthy; rolling back" >&2
            do_rollback
            exit 1
        fi
        fail "update ${tag} is not newer than running ${current_version}; downgrade/replay refused"
    fi
    operation_heartbeat helper-downloading
    work="$(mktemp -d /tmp/rmd-panel-update.XXXXXX)" || fail "mktemp failed"
    trap 'rm -rf "${work}"' EXIT
    base="https://github.com/RMDxRambod/RMD-Panel/releases/download/${tag}"
    # Downloads share the helper budget (round 18): 120s each
    # worst case, less when the flock wait already ate into the
    # deadline; the installer still needs its reserve after us.
    dl_timeout=$((HELPER_DEADLINE - $(date +%s) - 1200))
    [ "${dl_timeout}" -gt 120 ] && dl_timeout=120
    if [ "${dl_timeout}" -lt 10 ]; then
        fail "update time budget exhausted before downloading the installer; nothing ran, ask for the update again"
    fi
    curl -fsSL --proto '=https' --proto-redir '=https' --retry 5 --retry-connrefused --retry-delay 2 --retry-max-time "${dl_timeout}" --connect-timeout 15 --max-time "${dl_timeout}" \
        --speed-limit 1024 --speed-time 30 --proto '=https' --proto-redir '=https' \
        --max-filesize 1048576 \
        -o "${work}/SHA256SUMS.txt" "${base}/SHA256SUMS.txt" \
        || fail "could not download SHA256SUMS.txt for ${tag}"
    dl_timeout=$((HELPER_DEADLINE - $(date +%s) - 1200))
    [ "${dl_timeout}" -gt 120 ] && dl_timeout=120
    if [ "${dl_timeout}" -lt 10 ]; then
        fail "update time budget exhausted before downloading the installer; nothing ran, ask for the update again"
    fi
    curl -fsSL --proto '=https' --proto-redir '=https' --retry 5 --retry-connrefused --retry-delay 2 --retry-max-time "${dl_timeout}" --connect-timeout 15 --max-time "${dl_timeout}" \
        --speed-limit 1024 --speed-time 30 --proto '=https' --proto-redir '=https' \
        --max-filesize 1048576 \
        -o "${work}/install-rmd-panel.sh" "${base}/install-rmd-panel.sh" \
        || fail "could not download installer for ${tag}"
    want="$(awk '{ f=$2; sub(/^\*/, "", f); sub(/^\.\//, "", f); if (f == "install-rmd-panel.sh") print $1 }' "${work}/SHA256SUMS.txt" | head -n 1)"
    got="$(sha256sum "${work}/install-rmd-panel.sh" | awk '{print $1}')"
    [ "${#want}" -eq 64 ] && [ "${got}" = "${want}" ] \
        || fail "installer checksum mismatch for ${tag}; nothing ran"
    bash -n "${work}/install-rmd-panel.sh" \
        || fail "installer for ${tag} is not valid bash; nothing ran"
    # The installer preserves config/data, backs up, health-
    # checks and rolls back itself. No arguments: domain/IP mode
    # of the existing install is kept. This helper already holds
    # the shared install lock, so the installer must not retake it.
    # Run the installer as a waited child with TERM forwarding
    # (round 18): a systemd stop must reach the installer's own
    # TERM trap (rollback) and this helper must wait for that
    # rollback inside TimeoutStopSec instead of dying first and
    # leaving the outcome unrecorded. The shared deadline caps
    # the installer's download/health phases (see installer).
    operation_heartbeat installing
    RMD_PANEL_LOCK_HELD=1 \
        RMD_PANEL_INSTALL_DEADLINE_EPOCH="${HELPER_DEADLINE}" \
        bash "${work}/install-rmd-panel.sh" &
    installer_pid=$!
    trap 'kill -TERM "${installer_pid}" 2>/dev/null || true' TERM INT
    # Round 48: heartbeat while the installer runs (its own
    # phase touches win; this only proves the operation is
    # alive during the installer's pre-arm download).
    _hb_last=$(date +%s)
    while kill -0 "${installer_pid}" 2>/dev/null; do
        sleep 5
        _hb_now=$(date +%s)
        if [ $((_hb_now - _hb_last)) -ge 30 ]; then
            _hb_last=${_hb_now}
            operation_heartbeat installing
        fi
    done
    installer_rc=0
    wait "${installer_pid}" && installer_rc=0 || installer_rc=$?
    trap - TERM INT
    if [ "${installer_rc}" = "0" ]; then
        rm -f "${PROCESSING}"
        clear_operation
        restore_queued
        exit 0
    fi
    fail "installer for ${tag} failed (see journal); previous version handling is the installer's"
    ;;
rollback)
    do_rollback
    ;;
*)
    fail "unknown update action in request"
    ;;
esac
HELPER
    chmod 0755 "${UPDATE_HELPER_FILE}.new"
    chown root:root "${UPDATE_HELPER_FILE}.new" 2>/dev/null || true
    atomic_replace "${UPDATE_HELPER_FILE}.new" "${UPDATE_HELPER_FILE}"
    cat > "${UPDATE_SERVICE_UNIT_FILE}.new" <<EOF
[Unit]
Description=RMD PANEL in-panel update/rollback (root helper)
After=network.target network-online.target
Wants=network-online.target
StartLimitIntervalSec=300
StartLimitBurst=5

[Service]
Type=oneshot
ExecStart=/bin/bash ${UPDATE_HELPER_FILE}
TimeoutStartSec=3600s
TimeoutStopSec=900s
SyslogIdentifier=rmd-panel-update

[Install]
WantedBy=multi-user.target
EOF
    chmod 0644 "${UPDATE_SERVICE_UNIT_FILE}.new"
    atomic_replace "${UPDATE_SERVICE_UNIT_FILE}.new" "${UPDATE_SERVICE_UNIT_FILE}"
    cat > "${UPDATE_PATH_UNIT_FILE}.new" <<EOF
[Unit]
Description=RMD PANEL update request watcher

[Path]
PathExists=${UPDATE_REQUEST_FILE}
PathChanged=${UPDATE_REQUEST_FILE}
PathExists=${ENV_DIR}/.update-request.processing
Unit=rmd-panel-update.service

[Install]
WantedBy=multi-user.target
EOF
    chmod 0644 "${UPDATE_PATH_UNIT_FILE}.new"
    atomic_replace "${UPDATE_PATH_UNIT_FILE}.new" "${UPDATE_PATH_UNIT_FILE}"
}

# Probe the TLS mode the running daemon ACTUALLY serves (the DB
# tls record wins over config.json after first boot, so a
# config-only domain/IP change can silently do nothing).
# Prints: domain:<san-dns-name> | ip | http | unknown
probe_tls_mode() { # probe_tls_mode <port>
    local port="$1" san="" code=""
    # Bounded probe (round 15): a stalled TLS listener must not
    # hang the installer while it holds the install lock.
    if command -v openssl >/dev/null 2>&1 \
        && command -v timeout >/dev/null 2>&1; then
        san="$(printf '' | timeout 5 openssl s_client -connect "127.0.0.1:${port}" \
            -servername "${DOMAIN:-localhost}" 2>/dev/null \
            | timeout 5 openssl x509 -noout -ext subjectAltName 2>/dev/null \
            | tr ',' '\n' | sed -n 's/^[[:space:]]*DNS://p' | head -n 1)"
        if [ -n "${san}" ]; then
            printf 'domain:%s' "$(printf '%s' "${san}" | tr '[:upper:]' '[:lower:]')"
            return 0
        fi
        # TLS answers but with no DNS SAN: the IP certificate.
        if printf '' | timeout 5 openssl s_client -connect "127.0.0.1:${port}" \
            2>/dev/null | grep -q 'BEGIN CERTIFICATE'; then
            printf 'ip'
            return 0
        fi
    fi
    if command -v curl >/dev/null 2>&1; then
        code="$(curl -s -o /dev/null -w '%{http_code}' \
            --connect-timeout 2 --max-time 4 \
            "http://127.0.0.1:${port}/" 2>/dev/null || true)"
        if [ -n "${code}" ] && [ "${code}" != "000" ]; then
            printf 'http'
            return 0
        fi
    fi
    printf 'unknown'
}

wait_admin_path() {
    local path="" attempt=0
    while [ "${attempt}" -lt 15 ]; do
        path="$(admin_path_from_journal)"
        if [ -n "${path}" ]; then
            printf '%s' "${path}"
            return 0
        fi
        attempt=$((attempt + 1))
        sleep 1
    done
    return 0
}

print_access_box() { # print_access_box <scheme> <host> <port> <admin-path> <username> <password>
    local scheme="$1" host="$2" port="$3" admin_path="$4" username="$5" password="$6"
    local url="${scheme}://${host}:${port}"
    if [ -n "${admin_path}" ]; then
        url="${url}/${admin_path}/ui/"
    else
        url="${url}/<مسیر-مخفی>/ui/"
    fi
    echo
    info "╔════════════════════════════════════════════════════════════╗"
    info "║              ✅ اطلاعات ورود پنل RMD PANEL                 ║"
    info "╚════════════════════════════════════════════════════════════╝"
    echo "  🌐 آدرس کامل پنل:  ${url}"
    echo "  👤 نام کاربری:     ${username}"
    if [ -n "${password}" ]; then
        echo "  🔑 رمز عبور:       ${password}"
    else
        echo "  🔑 رمز عبور:       رمز فعلی خودتان (از روی هش قابل بازیابی نیست)"
    fi
    echo "  🔁 دیدن دوبارهٔ همین اطلاعات:"
    echo "       sudo bash install-rmd-panel.sh --show-info"
    echo "  ⚠ این اطلاعات را همین حالا ذخیره کنید و برای کسی نفرستید."
    if [ -z "${admin_path}" ]; then
        warn "مسیر مخفی پنل از لاگ خوانده نشد؛ سرویس را ری‌استارت کنید و --show-info را بزنید: sudo systemctl restart ${SERVICE_NAME}"
    fi
    info "══════════════════════════════════════════════════════════════"
    echo
}

show_installed_info() {
    [ "$(id -u)" -eq 0 ] || die "برای دیدن اطلاعات ورود با sudo اجرا کنید: sudo bash install-rmd-panel.sh --show-info"
    [ -f "${INSTALL_DIR}/config.json" ] || die "پنل نصب‌شده‌ای پیدا نشد (${INSTALL_DIR}/config.json نیست). اول نصب کنید."
    local domain ip_mode port username password scheme host admin_path
    # خواندن دقیق از بخش‌های tls/server کانفیگ (نه اولین کلید هم‌نام در
    # هر جای فایل)؛ بدون python3 همان خواندن قدیمی می‌ماند.
    if command -v python3 >/dev/null 2>&1; then
        local parsed
        parsed="$(python3 - "${INSTALL_DIR}/config.json" <<'PYEOF'
import json, sys
try:
    cfg = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception:
    raise SystemExit(1)
server = cfg.get("server", {}) if isinstance(cfg, dict) else {}
tls = cfg.get("tls", {}) if isinstance(cfg, dict) else {}
def clean(v):
    return str(v or "").replace("\x1f", "").replace("\n", "")
print("\x1f".join([
    clean(tls.get("domain")),
    "true" if tls.get("ip_mode") else "false",
    clean(server.get("web_port")),
    clean(server.get("admin_username")),
]))
PYEOF
)" || die "کانفیگ پنل (${INSTALL_DIR}/config.json) خوانده نشد؛ خراب است و اطلاعاتی نشان داده نمی‌شود."
        IFS="$(printf '\037')" read -r domain ip_mode port username <<EOF_INFO
${parsed}
EOF_INFO
    else
        domain="$(config_string domain)"
        ip_mode="$(sed -n 's/.*"ip_mode":[[:space:]]*\(true\|false\).*/\1/p' "${INSTALL_DIR}/config.json" | head -n 1)"
        port="$(sed -n 's/.*"web_port":[[:space:]]*\([0-9]*\).*/\1/p' "${INSTALL_DIR}/config.json" | head -n 1)"
        username="$(config_string admin_username)"
    fi
    case "${port}" in
        ''|*[!0-9]*) die "پورت پنل از کانفیگ خوانده نشد؛ پنل را ری‌استارت کنید و دوباره بزنید: sudo bash install-rmd-panel.sh --show-info" ;;
    esac
    [ "${port}" -ge 1 ] && [ "${port}" -le 65535 ] \
        || die "پورت پنل در کانفیگ معتبر نیست (${port})؛ چیزی نشان داده نمی‌شود."
    [ -n "${username}" ] || username="admin"
    password="$(config_string admin_password)"
    case "${password}" in
        ""|pbkdf2-sha256\$*|change-me*|*placeholder*) password="" ;;
    esac
    if [ -n "${domain}" ] && [ "${ip_mode}" != "true" ] && ! example_domain "${domain}"; then
        scheme="https"; host="${domain}"
    else
        # حالت IP: آدرس واقعی همان است که وضعیت گواهی باینری می‌گوید؛
        # https فقط وقتی گواهی IP فعال است، وگرنه HTTP و علت زیر باکس.
        # اینجا انتظار/پولینگ نیست؛ وضعیت همین لحظه نشان داده می‌شود.
        load_ip_cert_status || true
        if [ "${IP_CERT_HTTPS}" = "true" ]; then
            scheme="https"
        else
            scheme="http"
        fi
        # IP فایل وضعیت فقط وقتی مبنای آدرس است که گواهی برای همان IP
        # فعال باشد؛ در شکست صدور ممکن است IP خصوصی/NAT ثبت شده باشد.
        if [ "${scheme}" = "https" ] && is_ipv4 "${IP_CERT_IP}"; then
            host="${IP_CERT_IP}"
        else
            host="$(detect_public_ip)"
        fi
        [ -n "${host}" ] || die "IP واقعی سرور پیدا نشد؛ اتصال شبکه را بررسی کنید و دوباره --show-info را بزنید."
    fi
    admin_path="$(admin_path_from_journal)"
    print_access_box "${scheme}" "${host}" "${port}" "${admin_path}" "${username}" "${password}"
    if [ "${ip_mode}" = "true" ] || [ -z "${domain}" ] || example_domain "${domain}"; then
        print_ip_cert_status_lines
        echo
    fi
}

if [ "${SHOW_INFO}" = "1" ]; then
    show_installed_info
    exit 0
fi

# ------------------------------------------------------------------------------
info "RMD PANEL — نصب پنل واحد"
echo

# ۱) root و سیستم‌عامل ---------------------------------------------------------
if [ "$(id -u)" -ne 0 ]; then
    die "این نصب‌کننده باید با دسترسی root اجرا شود. دستور را با sudo اجرا کنید."
fi

# One installer at a time: two concurrent runs (operator + the
# root update helper, or two terminals) must not interleave
# stop/backup/replace/rollback on the same install.
if [ "${DRY_RUN}" != "1" ] && [ "${RMD_PANEL_LOCK_HELD:-0}" != "1" ]; then
    # ONE shared per-install lock for installer, root update
    # helper, rmd CLI and restore: fragmented locks let a manual
    # update interleave with a helper/CLI/restore operation on
    # the same install. The helper/CLI hold this lock while
    # launching the installer and pass RMD_PANEL_LOCK_HELD=1.
    if ! command -v flock >/dev/null 2>&1; then
        die "flock روی این سرور نیست و قفل عملیات ممکن نیست؛ چیزی تغییر نکرد. پکیج util-linux را نصب کنید و دوباره اجرا کنید."
    fi
    if ! secure_lock_open 9 /run/lock/rmd-panel-install.lock root; then
        die "فایل قفل پنل امن نیست (symlink، مالک/مجوز نامعتبر یا غیرقابل‌نوشتن) و عملیات بدون قفل ادامه پیدا نمی‌کند؛ چیزی تغییر نکرد. دستور را با sudo اجرا کنید و اگر symlink است خودتان حذفش کنید."
    fi
    if ! flock -n 9; then
        die "یک نصب/آپدیت دیگر پنل همین حالا در حال اجراست؛ صبر کنید تمام شود و دوباره اجرا کنید. چیزی تغییر نکرد."
    fi
    # A manual run supersedes an unclaimed in-panel update
    # request (a claimed one means the helper holds the lock
    # above and this run would already have died): drop the
    # request + operation guard so the helper does not re-run
    # the installer for the same tag right after this update.
    if [ -f "${UPDATE_REQUEST_FILE}" ]; then
        warn "درخواست آپدیت داخل پنل هنوز توسط helper برداشته نشده بود؛ این اجرای دستی جای آن را می‌گیرد و درخواست قبلی حذف شد."
        rm -f "${UPDATE_REQUEST_FILE}"
    fi
    # Queued/spilled/claimed requests in the root-only dir are
    # superseded by this manual run too (round 15): left behind,
    # the helper would promote and replay them after this
    # install, possibly downgrading it. This run holds the
    # install lock, so no live helper owns them.
    for _stale_req in "${ENV_DIR}/.update-request.processing" \
            "${ENV_DIR}/.update-request.queued" \
            "${ENV_DIR}"/.update-request.queued.*; do
        if [ -e "${_stale_req}" ] || [ -L "${_stale_req}" ]; then
            warn "درخواست آپدیت صف‌شدهٔ قدیمی (${_stale_req}) با این اجرای دستی جایگزین و حذف شد تا بعداً replay نشود."
            rm -f "${_stale_req}"
        fi
    done
    # Cover this install with the operation guard too (round
    # 11), snapshotting any guard already present so only
    # that exact record is lifted at the end. Fail closed
    # (round 16): no guard, no install.
    acquire_shell_operation_guard \
        || die "قفل عملیات آپدیت پنل گرفته نشد (operation guard)؛ نصب بدون guard ادامه پیدا نمی‌کند و چیزی تغییر نکرد. چند دقیقه صبر کنید و دوباره اجرا کنید."
    # Collect orphaned temps/rescue sets from a power cut
    # (round 17) while this process holds the install lock.
    sweep_stale_panel_temps
fi

if [ ! -r /etc/os-release ]; then
    die "سیستم‌عامل شناسایی نشد (/etc/os-release نیست). فقط اوبونتو و دبیان پشتیبانی می‌شوند."
fi
# shellcheck disable=SC1091
. /etc/os-release
case "${ID:-}" in
    ubuntu)
        case "${VERSION_ID:-}" in
            2[0-9].*|[3-9][0-9].*) : ;;
            *) warn "نسخهٔ اوبونتو (${VERSION_ID:-نامشخص}) قدیمی است؛ اوبونتو 20.04 یا جدیدتر توصیه می‌شود." ;;
        esac
        ;;
    debian)
        case "${VERSION_ID:-}" in
            1[1-9]|[2-9][0-9]) : ;;
            *) warn "نسخهٔ دبیان (${VERSION_ID:-نامشخص}) قدیمی است؛ دبیان 11 یا جدیدتر توصیه می‌شود." ;;
        esac
        ;;
    *)
        die "سیستم‌عامل «${PRETTY_NAME:-${ID:-نامشخص}}» پشتیبانی نمی‌شود. فقط اوبونتو و دبیان."
        ;;
esac
ok "سیستم‌عامل: ${PRETTY_NAME:-${ID}}"

command -v systemctl >/dev/null 2>&1 || die "systemd پیدا نشد؛ این نصب‌کننده به systemd نیاز دارد."

case "$(uname -m)" in
    x86_64|amd64)   ARCH="amd64" ;;
    aarch64|arm64)  ARCH="arm64" ;;
    *) die "معماری پردازنده «$(uname -m)» پشتیبانی نمی‌شود (فقط amd64 و arm64)." ;;
esac
ok "معماری: ${ARCH}"

# checksum انتشار برای هر معماری جداگانه، اجباری و ثابت است.
case "${ARCH}" in
    amd64) RELEASE_SHA256="${RELEASE_SHA256_AMD64}" ;;
    arm64) RELEASE_SHA256="${RELEASE_SHA256_ARM64}" ;;
esac

# منابع سرور: فقط هشدار (نصب را متوقف نمی‌کند) تا مدیر قبل از فروش بداند.
CPU_CORES="$(nproc 2>/dev/null || echo 0)"
RAM_MB="$(awk '/^MemTotal:/ {print int($2/1024)}' /proc/meminfo 2>/dev/null || echo 0)"
DISK_FREE_GB="$(df -Pk /opt 2>/dev/null | awk 'NR==2 {print int($4/1024/1024)}')"
info "منابع این سرور: ${CPU_CORES} هسته CPU ، ${RAM_MB}MB RAM ، ${DISK_FREE_GB:-نامشخص}GB فضای آزاد دیسک"
info "پیشنهاد شروع: 2 vCPU و 2GB RAM و 20GB SSD و حداقل 1TB ترافیک ماهانه؛ فروش جدی: 4 vCPU و 4 تا 8GB RAM و 40 تا 80GB NVMe و 4TB+ ترافیک."
if [ "${CPU_CORES:-0}" -lt 2 ] 2>/dev/null; then
    warn "CPU این سرور کمتر از پیشنهاد شروع (2 vCPU) است؛ برای تست شاید کافی باشد، برای فروش نه."
fi
if [ "${RAM_MB:-0}" -gt 0 ] && [ "${RAM_MB}" -lt 1800 ]; then
    warn "RAM این سرور کمتر از پیشنهاد شروع (2GB) است؛ زیر بار فروش ممکن است کند شود یا سرویس ری‌استارت شود."
fi
if [ -n "${DISK_FREE_GB:-}" ] && [ "${DISK_FREE_GB}" -lt 10 ] 2>/dev/null; then
    warn "فضای آزاد دیسک کمتر از 10GB است؛ برای بکاپ و لاگ جا کم می‌آورید. حداقل 20GB SSD برای شروع پیشنهاد می‌شود."
fi


# Round 19: default-node port preflight + legacy-service check
# BEFORE any change (apt, config, env, resolver, firewall,
# binary). --with-node / disabled default node skip the port
# claim; a foreign listener on 53/80/443/... stops here with
# nothing changed instead of surfacing after the install.
panel_node_preflight

# ۲) وابستگی‌های حداقلی ---------------------------------------------------------
need_pkgs=""
command -v curl >/dev/null 2>&1 || need_pkgs="${need_pkgs} curl"
command -v sha256sum >/dev/null 2>&1 || need_pkgs="${need_pkgs} coreutils"
[ -r /etc/ssl/certs/ca-certificates.crt ] || need_pkgs="${need_pkgs} ca-certificates"
if [ -n "${need_pkgs}" ] && [ "${DRY_RUN}" = "1" ]; then
    warn "حالت بررسی (dry-run): وابستگی‌های${need_pkgs} در نصب واقعی نصب می‌شوند؛ الان چیزی نصب نشد."
elif [ -n "${need_pkgs}" ]; then
    info "نصب وابستگی‌های لازم:${need_pkgs}"
    # shellcheck disable=SC2086
    if ! DEBIAN_FRONTEND=noninteractive apt-get update -qq || \
        ! DEBIAN_FRONTEND=noninteractive apt-get install -y -qq ${need_pkgs}; then
        die "نصب وابستگی‌ها ناموفق بود. اتصال اینترنت سرور و مخازن apt را بررسی کنید."
    fi
fi

# ۳) دامنه --------------------------------------------------------------------
DOMAIN="$(printf '%s' "${DOMAIN}" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')"
EXPLICIT_DOMAIN="${DOMAIN}"
EXISTING_DOMAIN=""
# Incomplete fresh install from a previous run (SIGKILL/power
# loss after the marker was written): clean exactly that
# attempt's files and install fresh, instead of dead-ending on
# the data guard below. A marker whose panel is actually up and
# answering means the attempt had completed: keep it.
if [ -f "${FRESH_MARKER}" ]; then
    _marker_stage="$(sed -n 's/^stage=//p' "${FRESH_MARKER}" | head -n 1)"
    HAD_UPDATE_UNITS="$(sed -n 's/^had_update_units=//p' \
        "${FRESH_MARKER}" | head -n 1)"
    [ "${HAD_UPDATE_UNITS}" = "1" ] || HAD_UPDATE_UNITS=0
    if [ "${_marker_stage}" = "healthy" ]; then
        [ "${DRY_RUN}" = "1" ] || rm -f "${FRESH_MARKER}"
    elif [ "${DRY_RUN}" = "1" ]; then
        warn "نصب تازهٔ قبلی ناتمام مانده است (مارکر ${FRESH_MARKER})؛ در نصب واقعی فایل‌های همان تلاش پاک و نصب تازه از اول انجام می‌شود."
    else
        _marker_port="$(sed -n 's/.*"web_port":[[:space:]]*\([0-9]*\).*/\1/p' \
            "${INSTALL_DIR}/config.json" 2>/dev/null | head -n 1)"
        # Identity, not any HTTP answer: a foreign process on
        # the port must not preserve an incomplete install.
        _marker_ok=0
        if [ -n "${_marker_port}" ] \
            && systemctl is-active --quiet "${SERVICE_NAME}" 2>/dev/null; then
            # Bounded probe retry: a panel still warming up
            # must not read as a dead install (round 16).
            _marker_try=0
            while [ "${_marker_try}" -lt 6 ]; do
                if panel_identity_probe "${_marker_port}" \
                        "$(panel_admin_path)" "" \
                    && panel_listener_owner_ok "${_marker_port}"; then
                    _marker_ok=1
                    break
                fi
                _marker_try=$((_marker_try + 1))
                [ "${_marker_try}" -lt 6 ] && sleep 1
            done
        fi
        # Round 16: a complete data set (config + database +
        # master key, all non-empty regular files) is an
        # effectively successful install even when the service
        # happens to be stopped or the probe fails right now
        # (reboot before enable, admin stopped it, port moved).
        # The old code deleted that data. Preserve it and let
        # this run continue as a repair/update of the existing
        # install; only a genuinely partial attempt is cleaned.
        _marker_complete=0
        if [ -s "${INSTALL_DIR}/config.json" ] \
            && [ ! -L "${INSTALL_DIR}/config.json" ] \
            && [ -s "${INSTALL_DIR}/data.db" ] \
            && [ ! -L "${INSTALL_DIR}/data.db" ] \
            && [ -s "${INSTALL_DIR}/master.key" ] \
            && [ ! -L "${INSTALL_DIR}/master.key" ]; then
            _marker_complete=1
        fi
        if [ "${_marker_ok}" = "1" ]; then
            warn "نصب تازهٔ قبلی کامل شده و پنل پاسخ می‌دهد؛ مارکر ناتمام پاک شد و نصب موجود حفظ می‌شود."
            rm -f "${FRESH_MARKER}"
        elif [ "${_marker_complete}" = "1" ]; then
            warn "نصب تازهٔ قبلی دادهٔ کامل ساخته است (config و دیتابیس و کلید اصلی) ولی سرویس الان پاسخ نمی‌دهد؛ داده پاک نمی‌شود و این اجرا نصب موجود را تعمیر/به‌روز می‌کند."
            rm -f "${FRESH_MARKER}"
        else
            warn "نصب تازهٔ قبلی ناتمام مانده بود (قطع برق/کشتن پروسه)؛ فقط فایل‌های همان تلاش پاک می‌شود و نصب تازه از اول انجام می‌شود."
            FRESH_INSTALL=1
            cleanup_fresh_install
        fi
    fi
fi
if [ -L "${INSTALL_DIR}/config.json" ]; then
    die "کانفیگ پنل (${INSTALL_DIR}/config.json) symlink است؛ نصب متوقف شد و چیزی تغییر نکرد. آن را با فایل واقعی جایگزین کنید."
fi
if [ ! -f "${INSTALL_DIR}/config.json" ] && [ ! -f "${FRESH_MARKER}" ] \
    && { [ -f "${INSTALL_DIR}/data.db" ] || [ -f "${INSTALL_DIR}/master.key" ] \
         || [ -f "${INSTALL_DIR}/rmd-panel" ]; }; then
    die "نصب قبلی پنل هست ولی config.json حذف شده است؛ نصب تازه روی دادهٔ قبلی انجام نمی‌شود تا رمز و تنظیمات و دادهٔ فروش از بین نرود. config.json را از بکاپ برگردانید (پوشهٔ ${INSTALL_DIR}/backups) و دوباره اجرا کنید؛ چیزی تغییر نکرد."
fi
if [ -f "${INSTALL_DIR}/config.json" ]; then
    FRESH_INSTALL=0
    EXISTING_DOMAIN="$(sed -n 's/.*"domain":[[:space:]]*"\([^"]*\)".*/\1/p' "${INSTALL_DIR}/config.json" | head -n 1 | tr '[:upper:]' '[:lower:]')"
    EXISTING_IP_MODE="$(sed -n 's/.*"ip_mode":[[:space:]]*\(true\|false\).*/\1/p' "${INSTALL_DIR}/config.json" | head -n 1)"
    # آپدیت بدون دامنهٔ تازه: دامنهٔ واقعی قبلی حفظ می‌شود؛ دامنهٔ مثالی
    # قبلی یا حالت IP قبلی (دامنهٔ خالی) به حالت IP می‌رود.
    if [ -z "${DOMAIN}" ] && [ "${IP_MODE}" != "1" ] && [ -n "${EXISTING_DOMAIN}" ] \
       && ! example_domain "${EXISTING_DOMAIN}"; then
        DOMAIN="${EXISTING_DOMAIN}"
    fi
else
    FRESH_INSTALL=1
fi
# نصب قبلی با دامنهٔ مثالی خراب شده است؛ اجرای دوباره بدون دامنه آن را
# به حالت IP برمی‌گرداند تا سرویس بالا بیاید.
if [ "${FRESH_INSTALL}" = "0" ] && [ -z "${DOMAIN}" ] && [ "${IP_MODE}" != "1" ] \
   && [ -n "${EXISTING_DOMAIN:-}" ] && example_domain "${EXISTING_DOMAIN}"; then
    warn "دامنهٔ نصب قبلی «${EXISTING_DOMAIN}» مثالی است و واقعی نیست؛ این اجرا پنل را روی IP سرور بالا می‌آورد."
    IP_MODE=1
    DOMAIN=""
    # Round 14: plain update rescue must also reach the DB
    # record (marker below), or the stored example/loopback
    # record kept winning and every update rolled back.
    LEGACY_TLS_RESCUE=1
fi
if [ "${IP_MODE}" = "1" ] && [ -n "${EXPLICIT_DOMAIN}" ]; then
    die "هم --ip و هم --domain داده‌اید؛ فقط یکی را انتخاب کنید."
fi
if [ -z "${DOMAIN}" ] && [ "${IP_MODE}" != "1" ] && [ "${FRESH_INSTALL}" = "0" ]; then
    IP_MODE=1
    # Legacy loopback install (no domain, ip_mode not set):
    # same rescue as the example-domain case. An install
    # already in IP mode (ip_mode=true) needs no marker --
    # writing one on every plain update would override a
    # domain later set inside the panel.
    if [ -z "${EXISTING_DOMAIN:-}" ] \
        && [ "${EXISTING_IP_MODE:-}" != "true" ]; then
        LEGACY_TLS_RESCUE=1
        warn "نصب قبلی نه دامنه دارد نه حالت IP (فقط loopback)؛ این اجرا پنل را روی IP سرور بالا می‌آورد و رکورد دیتابیس را هم همان می‌کند."
    fi
fi
if [ -z "${DOMAIN}" ] && [ "${IP_MODE}" != "1" ]; then
    info "قبل از نصب با دامنه: رکورد A دامنهٔ واقعی‌تان را به IP همین سرور وصل کنید و پورت ۸۰ را باز بگذارید."
    ask "دامنهٔ واقعی پنل را وارد کنید (خالی = نصب روی IP سرور): " 0
    DOMAIN="$(printf '%s' "${ASK_VALUE}" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')"
    if [ -z "${DOMAIN}" ]; then
        IP_MODE=1
    fi
fi
if [ "${IP_MODE}" = "1" ]; then
    DOMAIN=""
    warn "حالت IP: برای IP عمومی سرور گواهی Let's Encrypt خودکار گرفته می‌شود (اعتبار حدود ۶ روز، تمدید خودکار) و پنل روی https://IP بالا می‌آید؛ پورت 80 باید از اینترنت باز باشد. اگر صدور نشد، پنل موقت با HTTP می‌ماند و خودش دوره‌ای دوباره تلاش می‌کند."
    warn "محدودیت تلگرام: وبهوک فقط پورت‌های 443/80/88/8443 را قبول می‌کند؛ اگر پورت پنل یکی از این‌ها نیست وبهوک روی IP وصل نمی‌شود و دامنه یا پورت 8443 لازم است. مینی‌اپ روی https://IP ممکن است توسط تلگرام رد شود و دامنه مطمئن‌تر است؛ بعداً با اجرای دوباره با --domain دامنه وصل می‌شود."
else
    if is_ipv4 "${DOMAIN}"; then
        IP_MODE=1
        DOMAIN=""
        warn "به‌جای دامنه IP داده‌اید؛ نصب روی IP سرور انجام می‌شود و گواهی IP خودکار گرفته می‌شود (پورت 80 باید از اینترنت باز باشد؛ تا صدور، پنل با HTTP بالا است)."
    elif example_domain "${DOMAIN}"; then
        die "دامنهٔ «${DOMAIN}» مثالی است و واقعی نیست؛ نصب با آن انجام نمی‌شود. دامنهٔ واقعی خودتان را بدهید (رکورد A به IP همین سرور + پورت ۸۰ باز) یا برای نصب روی IP این را بزنید: sudo bash install-rmd-panel.sh --ip"
    else
        valid_domain "${DOMAIN}" || die "دامنهٔ «${DOMAIN}» معتبر نیست. فقط نام دامنهٔ واقعی بدهید، بدون https:// و بدون پورت؛ یا برای نصب روی IP: sudo bash install-rmd-panel.sh --ip"
    fi
fi

# حالت بررسی خشک: همهٔ بررسی‌های بالا انجام شده؛ چیزی دانلود/نصب نمی‌شود.
if [ "${DRY_RUN}" = "1" ]; then
    case "${RELEASE_URL}" in
        https://*) ok "منبع باینری: دانلود HTTPS آماده است (در dry-run دانلود نشد)." ;;
        *) die "آدرس دانلود باید با https:// شروع شود." ;;
    esac
    [ -n "${RELEASE_SHA256}" ] || die "checksum انتشار برای معماری ${ARCH} تنظیم نشده است؛ نصب متوقف شد."
    EXPECTED_SHA="$(printf '%s' "${RELEASE_SHA256}" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')"
    case "${EXPECTED_SHA}" in
        *[!0-9a-f]*) die "مقدار checksum (sha256) معتبر نیست." ;;
    esac
    [ "${#EXPECTED_SHA}" -eq 64 ] || die "مقدار checksum (sha256) باید ۶۴ نویسه باشد."
    ok "checksum اجباری ${ARCH} در نصب واقعی حتماً بررسی می‌شود."
    echo
    ok "بررسی خشک (dry-run) تمام شد؛ هیچ چیزی روی سرور تغییر نکرد."
    if [ "${IP_MODE}" = "1" ]; then
        echo "  حالت: نصب روی IP سرور (گواهی IP خودکار با پورت 80 باز؛ تا صدور HTTP) | معماری: ${ARCH}"
    else
        echo "  دامنه: ${DOMAIN} | معماری: ${ARCH}"
    fi
    echo "  برای نصب واقعی، همان دستور را بدون --dry-run اجرا کنید."
    exit 0
fi

# ۴) دانلود/دریافت باینری -------------------------------------------------------
# Round 18: /tmp may be noexec (the -version probe dies as a
# fake wrong-arch) or a small tmpfs (download fills RAM).
# Pick a directory that really executes and has room.
DL_DIR="$(pick_binary_download_dir || true)"
[ -n "${DL_DIR}" ] || die "پوشهٔ قابل‌اجرا با فضای کافی برای دانلود باینری پیدا نشد (/tmp و /var/tmp و /root یا noexec‌اند یا پر). فضا آزاد کنید یا TMPDIR را به پوشه‌ای قابل‌اجرا با حداقل ۹۶MB فضای آزاد بدهید؛ چیزی تغییر نکرد."
TMP_BIN="$(mktemp "${DL_DIR}/rmd-panel-bin.XXXXXX")"
case "${RELEASE_URL}" in
    https://*) : ;;
    *) die "آدرس دانلود باید با https:// شروع شود." ;;
esac
# checksum انتشار اجباری و ثابت است؛ برای هر معماری جداگانه داخل اسکریپت
# ثبت شده و هیچ ورودی‌ای جای آن را نمی‌گیرد.
[ -n "${RELEASE_SHA256}" ] || die "checksum انتشار برای معماری ${ARCH} تنظیم نشده است؛ فایل نصب نشد."
EXPECTED_SHA="$(printf '%s' "${RELEASE_SHA256}" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')"
case "${EXPECTED_SHA}" in
    *[!0-9a-f]*)
        die "مقدار checksum (sha256) معتبر نیست." ;;
esac
[ "${#EXPECTED_SHA}" -eq 64 ] || die "مقدار checksum (sha256) باید ۶۴ نویسه باشد."
# Round 13: binary from the exact release this installer
# shipped in (RELEASE_TAG pinned beside the checksums);
# empty tag resolves latest once per attempt via
# panel-version.json and retries resolve+download
# consistently on mismatch. Checksum never weakened.
ACTUAL_SHA=""
_dl_attempt=0
while [ "${_dl_attempt}" -lt 3 ]; do
    _dl_attempt=$((_dl_attempt + 1))
    # Round 18 shared budget: under the update helper, every
    # attempt's curl (retries included, via --retry-max-time)
    # is capped by the time left to the helper deadline minus
    # the 900s swap/health/rollback reserve, so the helper unit
    # timeout can never SIGKILL the installer mid-swap. Manual
    # runs keep a 900s per-attempt ceiling instead of the old
    # 3-retries-x-900s worst case.
    _dl_budget=900
    case "${RMD_PANEL_INSTALL_DEADLINE_EPOCH:-}" in
        ''|*[!0-9]*) : ;;
        *)
            _dl_budget=$((RMD_PANEL_INSTALL_DEADLINE_EPOCH - $(date +%s) - 900))
            if [ "${_dl_budget}" -lt 30 ]; then
                die "بودجهٔ زمانی آپدیت برای دانلود باینری تمام شده است؛ پنل فعلی دست‌نخورده ماند و چیزی جایگزین نشد. دوباره از پنل درخواست آپدیت بدهید."
            fi
            [ "${_dl_budget}" -gt 900 ] && _dl_budget=900
            ;;
    esac
    _dl_tag="${RELEASE_TAG}"
    if [ -z "${_dl_tag}" ]; then
        _ver_json="$(mktemp "${DL_DIR}/rmd-version.XXXXXX")"
        if curl -fsSL --connect-timeout 15 --max-time "$([ "${_dl_budget}" -lt 60 ] && echo "${_dl_budget}" || echo 60)" \
                --max-filesize 1048576 --proto '=https' --tlsv1.2 \
                -o "${_ver_json}" \
                "https://github.com/RMDxRambod/RMD-Panel/releases/latest/download/panel-version.json" 2>/dev/null; then
            _ver="$(sed -n 's/.*"version"[[:space:]]*:[[:space:]]*"\([0-9][0-9.]*\)".*/\1/p' "${_ver_json}" | head -n 1)"
            case "${_ver}" in
                [0-9]*.[0-9]*.[0-9]*) _dl_tag="v${_ver}" ;;
            esac
        fi
        rm -f "${_ver_json}"
    fi
    case "${_dl_tag}" in
        v[0-9]*.[0-9]*.[0-9]*)
            DOWNLOAD_URL="https://github.com/RMDxRambod/RMD-Panel/releases/download/${_dl_tag}/rmd-panel-linux-${ARCH}" ;;
        *)
            DOWNLOAD_URL="${RELEASE_URL//\{arch\}/${ARCH}}" ;;
    esac
    update_operation_guard_phase downloading
    info "در حال دانلود پنل (${ARCH}${_dl_tag:+، ریلیز ${_dl_tag}})…"
    # Round 47: resume (-C -) so a cut/slow GitHub connection
    # continues from the bytes already on disk across curl
    # retries and attempts instead of restarting from zero.
    # The pinned sha256 below still decides acceptance; a
    # mismatch truncates before the next attempt.
    if ! curl -fL -C - --proto '=https' --proto-redir '=https' --retry 5 --retry-connrefused --retry-max-time "${_dl_budget}" \
        --connect-timeout 15 --max-time "${_dl_budget}" \
        --max-filesize 268435456 \
        --speed-limit 1024 --speed-time 60 \
        --proto '=https' --tlsv1.2 \
        -o "${TMP_BIN}" "${DOWNLOAD_URL}"; then
        # A complete file from a previous attempt makes the
        # resume request fail at EOF; the checksum decides.
        if [ -s "${TMP_BIN}" ] && \
            [ "$(sha256sum "${TMP_BIN}" | awk '{print $1}')" = "${EXPECTED_SHA}" ]; then
            ACTUAL_SHA="${EXPECTED_SHA}"
            break
        fi
        die "دانلود پنل ناموفق بود. اینترنت سرور را بررسی کنید و دوباره اجرا کنید."
    fi
    [ -s "${TMP_BIN}" ] || die "فایل دانلودشده خالی است؛ دوباره اجرا کنید."
    ACTUAL_SHA="$(sha256sum "${TMP_BIN}" | awk '{print $1}')"
    [ "${ACTUAL_SHA}" = "${EXPECTED_SHA}" ] && break
    if [ "${_dl_attempt}" -lt 3 ]; then
        warn "checksum باینری با ریلیز این نصب‌کننده نمی‌خواند (ممکن است ریلیز تازه وسط دانلود منتشر شده باشد)؛ تلاش دوبارهٔ یکدست…"
        # Round 47: never resume onto bytes that failed the
        # pinned checksum.
        : > "${TMP_BIN}"
        sleep 2
    fi
done
# Round 29: «دانلود تمام شد» only after the checksum verdict --
# printing it before the comparison claimed success for a file
# that was about to be rejected.
if [ "${ACTUAL_SHA}" != "${EXPECTED_SHA}" ]; then
    die "checksum فایل دانلودشده با مقدار مورد انتظار یکی نیست؛ فایل نصب نشد. دستور نصب را دوباره اجرا کنید تا نصب‌کننده و باینری از یک ریلیز بیایند."
fi
ok "دانلود تمام شد و checksum فایل درست است."

# فایل باید باینری لینوکسی همین معماری باشد.
ELF_MAGIC="$(od -An -N4 -tx1 "${TMP_BIN}" | tr -d ' \n')"
[ "${ELF_MAGIC}" = "7f454c46" ] || die "فایل دانلودشده باینری لینوکسی نیست؛ نصب متوقف شد."
chmod 0755 "${TMP_BIN}"
if command -v timeout >/dev/null 2>&1; then
    _bin_version="$(timeout 5 "${TMP_BIN}" -version 2>/dev/null)" \
        || die "باینری روی این سرور اجرا نشد (معماری یا فایل اشتباه). نصب متوقف شد."
    EXPECTED_PANEL_VERSION="$(printf '%s' "${_bin_version}" \
        | grep -oE 'v[0-9]+\.[0-9]+\.[0-9]+' | head -n 1 || true)"
fi

# ۵) کاربر و دایرکتوری‌ها -------------------------------------------------------
if ! id "${SERVICE_USER}" >/dev/null 2>&1; then
    useradd --system --no-create-home --home-dir "${INSTALL_DIR}" \
        --shell /usr/sbin/nologin "${SERVICE_USER}" \
        || die "ساخت کاربر سیستمی ${SERVICE_USER} ناموفق بود."
    ok "کاربر سیستمی ${SERVICE_USER} ساخته شد."
fi

install -d -o "${SERVICE_USER}" -g "${SERVICE_USER}" -m 0750 "${INSTALL_DIR}"
install -d -o "${SERVICE_USER}" -g "${SERVICE_USER}" -m 0700 "${INSTALL_DIR}/certs"
install -d -o "${SERVICE_USER}" -g "${SERVICE_USER}" -m 0700 "${INSTALL_DIR}/certs/acme"
# ACME migration (round 13): certificates issued under the
# legacy /opt/whiteprivatedns/certs/acme move (copy, never
# symlink) into the panel's own certs/acme -- the one
# directory the daemon now uses, inside ReadWritePaths.
# Existing panel certs win; legacy files are left in place.
if [ -d /opt/whiteprivatedns/certs/acme ] \
    && [ ! -L /opt/whiteprivatedns/certs/acme ] \
    && [ ! -L "${INSTALL_DIR}/certs" ]; then
    install -d -o "${SERVICE_USER}" -g "${SERVICE_USER}" -m 0700 \
        "${INSTALL_DIR}/certs/acme"
    for _acme_f in /opt/whiteprivatedns/certs/acme/*; do
        [ -f "${_acme_f}" ] && [ ! -L "${_acme_f}" ] || continue
        _acme_base="$(basename "${_acme_f}")"
        case "${_acme_base}" in *[!A-Za-z0-9._-]*) continue ;; esac
        if [ ! -e "${INSTALL_DIR}/certs/acme/${_acme_base}" ]; then
            safe_copy "${_acme_f}" \
                "${INSTALL_DIR}/certs/acme/${_acme_base}" 0600 \
                "${SERVICE_USER}:${SERVICE_USER}" || true
        fi
    done
fi
install -d -o root -g "${SERVICE_USER}" -m 0750 "${ENV_DIR}"

# فضای دیسک لازم پیش از بکاپ و توقف سرویس محاسبه می‌شود (دور ۸):
# بکاپ pre-update (کانفیگ+دیتابیس+WAL/SHM+کلید) + کپی .prev +
# باینری تازه + حاشیه. کشف پر بودن دیسک بعد از stop یعنی پنل
# خاموش و آپدیت نیمه‌کاره؛ اینجا هنوز هیچ چیزی تغییر نکرده است.
require_update_disk_space() {
    local need_kb=65536 f kb free_kb dest
    for f in "${INSTALL_DIR}/config.json" "${ENV_FILE}" \
             "${INSTALL_DIR}/data.db" "${INSTALL_DIR}/data.db-wal" \
             "${INSTALL_DIR}/data.db-shm" "${INSTALL_DIR}/master.key" \
             "${INSTALL_DIR}/version.json" \
             "${INSTALL_DIR}/default-node.desired" \
             "${INSTALL_DIR}/rmd-panel" "${TMP_BIN}"; do
        if [ -f "${f}" ] && [ ! -L "${f}" ]; then
            kb="$(du -sk "${f}" 2>/dev/null | awk '{print $1}')"
            case "${kb}" in ''|*[!0-9]*) kb=0 ;; esac
            need_kb=$((need_kb + kb))
        fi
    done
    dest="${INSTALL_DIR}"
    [ -d "${dest}" ] || dest="/opt"
    free_kb="$(df -Pk "${dest}" 2>/dev/null | awk 'NR==2 {print $4}')"
    case "${free_kb}" in
        ''|*[!0-9]*)
            warn "فضای آزاد دیسک خوانده نشد؛ ادامه با احتیاط." ;;
        *)
            if [ "${free_kb}" -lt "${need_kb}" ]; then
                die "فضای آزاد دیسک برای بکاپ و آپدیت کافی نیست (حدود ${need_kb}KB لازم، ${free_kb}KB آزاد). سرویس متوقف نشد و چیزی تغییر نکرد؛ فضا آزاد کنید و دوباره اجرا کنید."
            fi ;;
    esac
}
require_update_disk_space

# بکاپ کانفیگ/env نصب موجود همین حالا و قبل از مهاجرت کانفیگ (بخش ۶) و
# بازنویسی env (بخش ۷) گرفته می‌شود تا بکاپ pre-update وضعیت واقعی
# قبل از آپدیت باشد، نه بعد از تغییرها. دیتابیس/کلید در بخش ۱۰ و بعد
# از توقف سرویس به همین پوشه اضافه می‌شود.
if [ "${FRESH_INSTALL}" = "0" ]; then
    backup_pre_update config
fi
# Stop the old daemon BEFORE migrating config / rewriting env /
# backing up the database: a running daemon can rewrite config.json
# from memory and a live bbolt copy can tear. Prove it stopped.
TXN_WAS_ACTIVE=0
systemctl is-active --quiet "${SERVICE_NAME}" 2>/dev/null && TXN_WAS_ACTIVE=1
# Arm the rollback trap BEFORE stopping the service: the old
# order stopped first and armed after the .prev copy, so an
# interrupt in between left the panel stopped with no recovery.
arm_txn
if ! stop_verified "${SERVICE_NAME}"; then
    die "سرویس قبلی پنل متوقف نشد؛ آپدیت انجام نشد و چیزی جایگزین نشد. وضعیت را ببینید: systemctl status ${SERVICE_NAME}"
fi
HAD_PREV_BINARY=0
if [ -f "${INSTALL_DIR}/rmd-panel" ] && [ ! -L "${INSTALL_DIR}/rmd-panel" ]; then
    # Temp + fsync + rename + dir fsync: a torn .prev is not a
    # rollback target.
    safe_copy "${INSTALL_DIR}/rmd-panel" \
        "${INSTALL_DIR}/rmd-panel.prev" 0755 \
        || die "کپی نسخهٔ قبلی برای rollback ساخته نشد؛ چیزی جایگزین نشد."
    # Pin the snapshot in root-only ENV_DIR (round 11) before
    # anything replaces the binary.
    write_prev_pin \
        || die "ثبت checksum نسخهٔ قبلی در ${PREV_PIN_FILE} ناموفق بود؛ چیزی جایگزین نشد."
    HAD_PREV_BINARY=1
else
    rm -f "${INSTALL_DIR}/rmd-panel.prev" "${PREV_PIN_FILE}"
fi
save_prev_unit
if [ "${FRESH_INSTALL}" = "0" ]; then
    backup_pre_update data
    sync_update_state \
        || die "وضعیت rollback (.update-state.json) با نسخهٔ قبلی همگام نشد؛ چیزی جایگزین نشد."
else
    # Record what pre-exists, then mark the fresh attempt
    # incomplete BEFORE creating config/data: a kill/power cut
    # from here on is cleaned up by the next run (see the marker
    # check before the data guard), and the trap rollback uses
    # the same record.
    [ -f "${UPDATE_PATH_UNIT_FILE}" ] && HAD_UPDATE_UNITS=1
    {
        printf 'stage=installing\n'
        printf 'had_update_units=%s\n' "${HAD_UPDATE_UNITS}"
        for _f in config.json data.db data.db-wal data.db-shm \
                  master.key .update-state.json version.json admin-path.txt \
                  certs/cert.pem certs/key.pem; do
            if [ -e "${INSTALL_DIR}/${_f}" ]; then
                printf 'pre:%s=1\n' "${_f}"
            else
                printf 'pre:%s=0\n' "${_f}"
            fi
        done
    } > "${FRESH_MARKER}.tmp"
    chmod 0600 "${FRESH_MARKER}.tmp"
    atomic_replace "${FRESH_MARKER}.tmp" "${FRESH_MARKER}"
fi

# ۶) کانفیگ اولیه (فقط نصب تازه؛ آپدیت کانفیگ و داده را دست نمی‌زند) ----------
if [ "${FRESH_INSTALL}" = "1" ]; then
    GENERATED_ADMIN_PASSWORD="$(random_hex 12)"
    GENERATED_API_KEY="rmd_live_$(random_hex 16)"
    # Random panel port, but never one already listening on this
    # host: an occupied port would fail health and roll the whole
    # fresh install back for a coin flip.
    PANEL_PORT=""
    _port_try=0
    while [ "${_port_try}" -lt 50 ]; do
        _port_try=$((_port_try + 1))
        _candidate="$(( (RANDOM % 40000) + 20000 ))"
        if command -v ss >/dev/null 2>&1; then
            if ss -tln 2>/dev/null \
                | grep -Eq "[:.]${_candidate}[[:space:]]"; then
                continue
            fi
        elif command -v python3 >/dev/null 2>&1; then
            if ! python3 -c 'import socket,sys
s=socket.socket()
try:
    s.bind(("0.0.0.0", int(sys.argv[1])))
except OSError:
    raise SystemExit(1)' "${_candidate}" 2>/dev/null; then
                continue
            fi
        fi
        PANEL_PORT="${_candidate}"
        break
    done
    [ -n "${PANEL_PORT}" ] \
        || die "پورت آزاد برای پنل پیدا نشد (۵۰ تلاش)؛ پورت‌های اشغال سرور را بررسی کنید و دوباره اجرا کنید."
    # دامنه و ایمیل قبلاً اعتبارسنجی شده‌اند و نویسهٔ خطرناک برای JSON ندارند.
    case "${ADMIN_EMAIL}" in
        *[!A-Za-z0-9@._%+-]*)
            warn "ایمیل واردشده معتبر به نظر نمی‌رسد و نادیده گرفته شد."
            ADMIN_EMAIL="" ;;
    esac
    # auto_cert در هر دو حالت true است: با دامنه گواهی دامنه و در حالت
    # IP گواهی کوتاه‌عمر خود IP گرفته می‌شود؛ ip_mode فقط می‌گوید
    # دامنه‌ای در کار نیست.
    AUTO_CERT=true
    if [ "${IP_MODE}" = "1" ]; then IP_MODE_JSON=true; else IP_MODE_JSON=false; fi
    if [ "${WITH_NODE}" = "1" ]; then DNS_ENABLED=false; else DNS_ENABLED=true; fi
    safe_write "${INSTALL_DIR}/config.json" 0600 \
        "${SERVICE_USER}:${SERVICE_USER}" <<EOF
{
  "server": {
    "bind_host": "0.0.0.0",
    "web_port": ${PANEL_PORT},
    "admin_username": "admin",
    "admin_password": "${GENERATED_ADMIN_PASSWORD}",
    "api_key": "${GENERATED_API_KEY}",
    "api_bind": "127.0.0.1"
  },
  "dns": {"enabled": ${DNS_ENABLED}},
  "sniproxy": {"enabled": ${DNS_ENABLED}},
  "tls": {
    "auto_cert": ${AUTO_CERT},
    "ip_mode": ${IP_MODE_JSON},
    "domain": "${DOMAIN}",
    "email": "${ADMIN_EMAIL}",
    "cert_file": "certs/cert.pem",
    "key_file": "certs/key.pem"
  }
}
EOF
    if [ "${IP_MODE}" = "1" ]; then
        ok "کانفیگ اولیه ساخته شد (حالت IP، پورت پنل: ${PANEL_PORT})."
    else
        ok "کانفیگ اولیه ساخته شد (دامنه: ${DOMAIN}، پورت پنل: ${PANEL_PORT})."
    fi
else
    # مهاجرت امن کانفیگ قدیمی: بلاک تنظیمات قدیمیِ مدل قبلی
    # از config.json حذف می‌شود؛ باینری جدید آن را نمی‌خواند و بقیهٔ
    # کلیدهای کاستوم می‌مانند. اگر تغییر دامنه/حالت IP/with-node
    # خواسته شده ولی اعمالش ممکن نباشد (python3 نیست یا JSON خراب
    # است)، نصب با خطای روشن متوقف می‌شود و موفقیت الکی چاپ نمی‌شود.
    CONFIG_CHANGE_REQUESTED=0
    if [ -n "${EXPLICIT_DOMAIN}" ] || [ "${LEGACY_TLS_RESCUE}" = "1" ] \
        || { [ "${IP_MODE}" = "1" ] && [ "${EXPLICIT_IP}" = "1" ]; } \
        || [ "${WITH_NODE_GIVEN}" = "1" ]; then
        CONFIG_CHANGE_REQUESTED=1
    fi
    if command -v python3 >/dev/null 2>&1; then
        if python3 - "${INSTALL_DIR}/config.json" "${DOMAIN}" "${IP_MODE}" "${WITH_NODE}" "${WITH_NODE_GIVEN}" "${CONFIG_CHANGE_REQUESTED}" <<'PYEOF'
import json, os, stat, sys, tempfile
path = sys.argv[1]
want_domain = sys.argv[2] if len(sys.argv) > 2 else None
ip_mode = len(sys.argv) > 3 and sys.argv[3] == "1"
with_node = len(sys.argv) > 4 and sys.argv[4] == "1"
with_node_given = len(sys.argv) > 5 and sys.argv[5] == "1"
change_requested = len(sys.argv) > 6 and sys.argv[6] == "1"
try:
    with open(path, encoding="utf-8") as fh:
        cfg = json.load(fh)
except Exception:
    # unreadable/legacy JSON: leave untouched unless a change was asked
    sys.exit(3 if change_requested else 0)
if not isinstance(cfg, dict):
    sys.exit(3 if change_requested else 0)
retired = [k for k, v in cfg.items() if isinstance(v, dict)
           and "public_key" in v and "server_url" in v]
for k in retired:
    cfg.pop(k, None)
changed = bool(retired)
if with_node_given:
    for section in ("dns", "sniproxy"):
        sec = cfg.get(section)
        if not isinstance(sec, dict):
            sec = {}
            cfg[section] = sec
        if sec.get("enabled") is not (not with_node):
            sec["enabled"] = not with_node
            changed = True
if want_domain is not None:
    tls = cfg.get("tls")
    if not isinstance(tls, dict):
        tls = {}
        cfg["tls"] = tls
    new_domain = "" if ip_mode else want_domain
    if tls.get("domain") != new_domain:
        tls["domain"] = new_domain
        changed = True
    # Round 13: auto_cert is only forced on when the
    # operator explicitly asked for a domain/IP change in
    # this run. A plain update used to flip an operator's
    # deliberate auto_cert=false back to True every time.
    if change_requested and tls.get("auto_cert") is not True:
        tls["auto_cert"] = True
        changed = True
    # ip_mode is the explicit opt-in that lets the binary bind 0.0.0.0
    # with no domain (HTTPS once the IP certificate is issued, plain
    # HTTP until then); without it the panel fails closed to loopback
    # and <server-IP>:<port> never answers.
    if tls.get("ip_mode") is not ip_mode:
        tls["ip_mode"] = ip_mode
        changed = True
if not changed:
    sys.exit(0)
st = os.stat(path)
fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".config-")
try:
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(cfg, fh, ensure_ascii=False, indent=2)
        fh.write("\n")
        fh.flush()
        os.fsync(fh.fileno())
    try:
        os.chown(tmp, st.st_uid, st.st_gid)
    except OSError:
        pass  # ownership is best-effort; removal must not fail over it
    os.chmod(tmp, stat.S_IMODE(st.st_mode))
    os.replace(tmp, path)
    dir_fd = os.open(os.path.dirname(path) or ".", os.O_RDONLY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)
except Exception:
    try:
        os.unlink(tmp)
    except OSError:
        pass
    sys.exit(3 if change_requested else 0)
PYEOF
        then
            ok "کانفیگ قدیمی مهاجرت شد (تنظیمات مدل قبلی حذف شد)."
        else
            die "تغییر خواسته‌شده روی کانفیگ پنل اعمال نشد (config.json خوانده/نوشته نشد)؛ نصب متوقف شد و دامنه/حالت قبلی عوض نشد. سلامت ${INSTALL_DIR}/config.json را بررسی کنید و دوباره اجرا کنید."
        fi
    elif [ "${CONFIG_CHANGE_REQUESTED}" = "1" ] \
        && { [ "${EXPLICIT_DOMAIN}" != "${EXISTING_DOMAIN:-}" ] \
             || { [ "${IP_MODE}" = "1" ] && [ -n "${EXISTING_DOMAIN:-}" ]; }; }; then
        die "برای عوض‌کردن دامنه/حالت IP روی نصب موجود python3 لازم است و روی این سرور نیست؛ چیزی تغییر نکرد. اول python3 را نصب کنید (apt-get install python3) و دوباره اجرا کنید."
    fi
    PANEL_PORT="$(sed -n 's/.*"web_port":[[:space:]]*\([0-9]*\).*/\1/p' "${INSTALL_DIR}/config.json" | head -n 1)"
    [ -n "${PANEL_PORT}" ] || PANEL_PORT="8080"
    ok "نصب قبلی پیدا شد؛ کانفیگ و دادهٔ فعلی حفظ می‌شود (آپدیت درجا)."
    if [ "${IP_MODE}" = "1" ]; then
        ok "پنل روی IP سرور تنظیم شد؛ گواهی IP خودکار گرفته می‌شود (پورت 80 باز) و تا صدور پنل با HTTP بالا است؛ دامنه بعداً با --domain وصل می‌شود."
    elif [ -n "${EXPLICIT_DOMAIN}" ] && [ "${DOMAIN}" != "${EXISTING_DOMAIN:-}" ]; then
        ok "دامنهٔ پنل به «${DOMAIN}» وصل شد؛ رکورد A و پورت ۸۰ را بررسی کنید تا گواهی صادر شود."
    fi
fi

# ۶ب) مارکر یک‌بارمصرف نود پیش‌فرض: فقط وقتی --with-node/--without-node
# صریح داده شده نوشته می‌شود. تنظیم DB بر config اولویت دارد، پس تغییر
# config به‌تنهایی وضعیت ذخیره‌شدهٔ نود پیش‌فرض را عوض نمی‌کرد؛ دیمن این
# مارکر را در بوت می‌خواند، اعمال و حذف می‌کند. آپدیت عادی مارکر نمی‌نویسد
# و فعال/غیرفعال‌بودن نود پیش‌فرض دقیقاً مثل قبل می‌ماند.
if [ "${WITH_NODE_GIVEN}" = "1" ]; then
    if [ "${WITH_NODE}" = "1" ]; then DEFAULT_NODE_DESIRED=off; else DEFAULT_NODE_DESIRED=on; fi
    printf '%s\n' "${DEFAULT_NODE_DESIRED}" \
        | safe_write "${INSTALL_DIR}/default-node.desired" 0600 \
            "${SERVICE_USER}:${SERVICE_USER}" \
        || die "مارکر نود پیش‌فرض نوشته نشد؛ نصب متوقف شد."
    if [ "${DEFAULT_NODE_DESIRED}" = "off" ]; then
        ok "نود پیش‌فرض داخلی غیرفعال می‌شود؛ پورت‌های 53/80/443 برای نود جدا آزاد می‌مانند و خود پنل بالا می‌ماند."
    else
        ok "نود پیش‌فرض داخلی فعال می‌شود (موتور DNS و رلهٔ خود پنل)."
    fi
fi

# ۶ج) مارکر یک‌بارمصرف حالت TLS: تغییر صریح دامنه/حالت IP روی نصب
# موجود. رکورد tls دیتابیس بر config.json مقدم است، پس تغییر کانفیگ
# به‌تنهایی اعمال نمی‌شد و نصب‌کننده در پایان شکست اعلام می‌کرد.
# دیمن این مارکر را در بوت بعدی مصرف می‌کند، رکورد دیتابیس را همان
# می‌کند و حذفش می‌کند. آپدیت عادی (بدون --domain/--ip صریح) مارکر
# نمی‌نویسد تا دامنه‌ای که داخل پنل عوض شده دست نخورد؛ نصب تازه هم
# مارکر نمی‌خواهد چون کانفیگ اولیه رکورد دیتابیس را seed می‌کند.
if [ "${FRESH_INSTALL}" = "0" ] \
    && { [ -n "${EXPLICIT_DOMAIN}" ] || [ "${EXPLICIT_IP}" = "1" ] \
         || [ "${LEGACY_TLS_RESCUE}" = "1" ]; }; then
    if [ "${IP_MODE}" = "1" ]; then
        TLS_MODE_DESIRED="ip"
    else
        TLS_MODE_DESIRED="domain:${DOMAIN}"
    fi
    printf '%s\n' "${TLS_MODE_DESIRED}" \
        | safe_write "${INSTALL_DIR}/tls-mode.desired" 0600 \
            "${SERVICE_USER}:${SERVICE_USER}" \
        || die "مارکر حالت TLS نوشته نشد؛ تغییر دامنه/حالت IP اعمال نشد و نصب متوقف شد. فضای دیسک و دسترسی ${INSTALL_DIR} را بررسی کنید و همین دستور را دوباره اجرا کنید."
    if [ "${IP_MODE}" = "1" ]; then
        ok "حالت IP در بوت بعدی روی دیتابیس پنل هم اعمال می‌شود."
    else
        ok "دامنهٔ «${DOMAIN}» در بوت بعدی روی دیتابیس پنل هم اعمال می‌شود و صدور گواهی خودکار شروع می‌شود (رکورد A و پورت ۸۰ لازم است)."
    fi
fi

# ۷) فایل env سرویس (خالی؛ فقط برای سازگاری unit و پاک‌سازی نصب‌های قبلی) ----
# فایل env از نو نوشته می‌شود، پس متغیرهای قدیمیِ مدل قبلی از نصب‌های
# قبلی خودکار حذف می‌شوند. پنل برای کارکردن به هیچ متغیر محیطی نیاز ندارد.
# Preserve operator variables (e.g. WHITEPRIVATEDNS_UPDATE_CHECK);
# only legacy activation/license keys from the retired model go.
if [ -f "${ENV_FILE}" ] && [ ! -L "${ENV_FILE}" ]; then
    grep -Ev '^[A-Z_]*(ACTIVATION|LICENSE|LICENCE)[A-Z_]*=' \
        "${ENV_FILE}" > "${ENV_FILE}.new" || true
else
    : > "${ENV_FILE}.new"
fi
[ -s "${ENV_FILE}.new" ] \
    || printf '# RMD PANEL: no environment variables are required.\n' > "${ENV_FILE}.new"
chmod 0600 "${ENV_FILE}.new"
atomic_replace "${ENV_FILE}.new" "${ENV_FILE}"

# ۸) پورت ۵۳: آزادکردن از systemd-resolved (فقط اگر stub فعال است) ------------
# Round 58: freeing port 53 is only necessary when the built-in
# node will bind it. With the default node off (separate node
# owns the ports) and no drop-in of ours already in place, the
# host resolver is none of this installer's business: a healthy
# stub symlink stays exactly as it is, no drop-in is written
# and no public resolver replaces anything. (A drop-in already
# present means an earlier takeover disabled the stub, so the
# self-healing below still runs; unknown state keeps the safe
# free-the-port behaviour.)
_resolver_takeover=1
if systemctl is-active --quiet systemd-resolved 2>/dev/null \
    && [ "$(panel_default_node_state)" = "off" ] \
    && [ ! -f /etc/systemd/resolved.conf.d/rmd-panel.conf ]; then
    _resolver_takeover=0
    info "نود پیش‌فرض داخلی خاموش است؛ resolver سیستم (systemd-resolved) دست نخورد."
fi
if [ "${_resolver_takeover}" = "1" ] \
    && systemctl is-active --quiet systemd-resolved 2>/dev/null; then
    # Root-owned resolver marker (round 11): uninstall must
    # never restore a service-forged resolv.conf from the
    # service-writable install dir.
    install -d -o root -g "${SERVICE_USER}" -m 0750 "${ENV_DIR}" 2>/dev/null \
        || mkdir -p "${ENV_DIR}"
    if [ ! -f "${RESOLV_MARKER_FILE}" ] || [ -L "${RESOLV_MARKER_FILE}" ]; then
        if [ ! -f /etc/systemd/resolved.conf.d/rmd-panel.conf ]; then
            # First takeover: record the current resolv.conf.
            if [ -L /etc/resolv.conf ]; then
                printf 'symlink\n%s\n' "$(readlink /etc/resolv.conf)"
            elif [ -f /etc/resolv.conf ]; then
                printf 'file\n'; cat /etc/resolv.conf
            else
                printf 'absent\n'
            fi | safe_write "${RESOLV_MARKER_FILE}" 0600 "root:root" \
                || die "وضعیت قبلی resolver ذخیره نشد؛ نصب متوقف شد تا برگشت آن ممکن بماند."
        elif [ -f "${INSTALL_DIR}/.resolv-backup" ] \
            && [ ! -L "${INSTALL_DIR}/.resolv-backup" ] \
            && [ "$(head -n 1 "${INSTALL_DIR}/.resolv-backup" 2>/dev/null)" = "symlink" ] \
            && { [ "$(sed -n '2p' "${INSTALL_DIR}/.resolv-backup" 2>/dev/null)" = "/run/systemd/resolve/stub-resolv.conf" ] \
                 || [ "$(sed -n '2p' "${INSTALL_DIR}/.resolv-backup" 2>/dev/null)" = "/run/systemd/resolve/resolv.conf" ]; }; then
            # Legacy migration, narrowly: only the known
            # systemd-resolved symlink targets are carried
            # into the root marker. Any other legacy content
            # is service-forgeable and is not trusted.
            printf 'symlink\n%s\n' \
                "$(sed -n '2p' "${INSTALL_DIR}/.resolv-backup")" \
                | safe_write "${RESOLV_MARKER_FILE}" 0600 "root:root" || true
        else
            warn "نشان قدیمی resolver در پوشهٔ سرویس قابل اعتماد نیست و به نشان ریشه‌مالک منتقل نشد؛ هنگام حذف، resolv.conf دست نمی‌خورد."
        fi
    fi
    # The legacy service-writable marker is never read again.
    rm -f "${INSTALL_DIR}/.resolv-backup"
    # Self-healing resolver (round 13): idempotent on every
    # run, not only first takeover. A drop-in left behind
    # with a broken resolv.conf (stub-only, dangling,
    # missing, empty) is repaired atomically; a valid
    # operator resolv.conf -- file or symlink -- is kept
    # exactly as it is (round 58).
    _dropin_changed=0
    install -d -m 0755 /etc/systemd/resolved.conf.d
    if [ ! -f /etc/systemd/resolved.conf.d/rmd-panel.conf ] \
        || ! grep -qx 'DNSStubListener=no' \
            /etc/systemd/resolved.conf.d/rmd-panel.conf 2>/dev/null; then
        _dropin_tmp="$(mktemp /etc/systemd/resolved.conf.d/.rmd-panel.XXXXXX)" \
            || die "فایل drop-in مربوط به systemd-resolved ساخته نشد؛ نصب متوقف شد."
        printf '[Resolve]\nDNSStubListener=no\n' > "${_dropin_tmp}"
        chmod 0644 "${_dropin_tmp}"
        atomic_replace "${_dropin_tmp}" \
            /etc/systemd/resolved.conf.d/rmd-panel.conf \
            || die "فایل drop-in مربوط به systemd-resolved ثبت نشد؛ نصب متوقف شد."
        _dropin_changed=1
    fi
    # Round 58: repair only a resolv.conf that will really be
    # broken once the stub is off (stub-only/dangling/missing);
    # a healthy symlink or operator file is left untouched and
    # no public resolver is written without necessity -- the
    # repair repoints at resolved's upstream file first.
    panel_resolver_repair /etc/resolv.conf \
        /run/systemd/resolve/resolv.conf \
        || die "resolv.conf اصلاح نشد؛ نصب متوقف شد."
    case "${PANEL_RESOLVER_ACTION}" in
        upstream)
            info "resolv.conf به فایل upstream مربوط به systemd-resolved وصل شد (بدون ریزالور عمومی)."
            ;;
        public)
            info "resolv.conf خراب بود و upstream سالمی هم نبود؛ با nameserverهای عمومی به‌صورت اتمیک اصلاح شد."
            ;;
    esac
    if [ "${_dropin_changed}" = "1" ]; then
        info "آزادکردن پورت ۵۳ از systemd-resolved…"
        # Round 29: «پورت ۵۳ آزاد شد» only when the restart
        # actually succeeded -- and, when ss is available, only
        # once the 127.0.0.53 stub listener is really gone.
        if ! systemctl restart systemd-resolved; then
            warn "ری‌استارت systemd-resolved ناموفق بود؛ پورت ۵۳ هنوز آزاد نشده است. اگر پنل بالا نیامد پورت ۵۳ را بررسی کنید."
        elif command -v ss >/dev/null 2>&1 \
            && ss -lntu 2>/dev/null | grep -qE '127\.0\.0\.53(%[^[:space:]]*)?:53[[:space:]]'; then
            warn "systemd-resolved ری‌استارت شد ولی stub آن (127.0.0.53:53) هنوز گوش می‌دهد؛ پورت ۵۳ آزاد نشده است. اگر پنل بالا نیامد پورت ۵۳ را بررسی کنید."
        else
            ok "پورت ۵۳ آزاد شد."
        fi
    fi
fi

# ۹) فایروال (فقط اگر ufw فعال است؛ قانون تکراری ساخته نمی‌شود) ----------------
UFW_STATUS=""
if command -v ufw >/dev/null 2>&1; then
    UFW_STATUS="$(ufw status 2>/dev/null || true)"
fi
case "${UFW_STATUS}" in
    "Status: active"*) UFW_ACTIVE=1 ;;
    *) UFW_ACTIVE=0 ;;
esac
if [ "${UFW_ACTIVE}" = "1" ]; then
    info "بازکردن پورت‌های لازم در فایروال (ufw)…"
    # Round 29: exact protocols only -- a bare `ufw allow 853`
    # opens UDP too, which nothing here listens on. DNS is the
    # only dual-protocol port; everything else is TCP. Count
    # outcomes and claim success only when every rule landed.
    _ufw_ok=0
    _ufw_fail=0
    _ufw_failed=""
    for _rule in 53/tcp 53/udp 80/tcp 443/tcp 853/tcp 8443/tcp \
            5222/tcp 5223/tcp 2099/tcp 8393/tcp "${PANEL_PORT}/tcp"; do
        if ufw allow "${_rule}" >/dev/null 2>&1; then
            _ufw_ok=$((_ufw_ok + 1))
        else
            _ufw_fail=$((_ufw_fail + 1))
            _ufw_failed="${_ufw_failed} ${_rule}"
            warn "بازکردن ${_rule} در ufw ناموفق بود."
        fi
    done
    if [ "${_ufw_fail}" -eq 0 ]; then
        ok "قوانین فایروال تنظیم شد (${_ufw_ok} قانون: 53/tcp و 53/udp، بقیه فقط TCP)."
    else
        warn "قوانین فایروال کامل تنظیم نشد: ${_ufw_ok} قانون موفق، ${_ufw_fail} قانون ناموفق (${_ufw_failed# }). این پورت‌ها را خودتان در فایروال باز کنید: sudo ufw allow <port>/<proto>"
    fi
else
    warn "فایروال ufw فعال نیست؛ اگر فایروال دیگری دارید این پورت‌ها را خودتان باز کنید: 53/tcp و 53/udp (DNS)، و فقط TCP برای 80, 443, 853, 8443, 5222, 5223, 2099, 8393 و پورت پنل (${PANEL_PORT})."
fi

# هشدار رکورد A (فقط هشدار؛ انتشار DNS ممکن است طول بکشد)
PUBLIC_IP="$(detect_public_ip)"
if [ "${IP_MODE}" != "1" ]; then
    RESOLVED_IP="$(getent hosts "${DOMAIN}" 2>/dev/null | awk '{print $1}' | head -n 1 || true)"
    if [ -n "${PUBLIC_IP}" ] && [ -n "${RESOLVED_IP}" ] && [ "${RESOLVED_IP}" != "${PUBLIC_IP}" ]; then
        warn "دامنهٔ ${DOMAIN} الان به ${RESOLVED_IP} اشاره می‌کند، نه به IP این سرور (${PUBLIC_IP}). تا رکورد A درست نشود گواهی HTTPS صادر نمی‌شود."
    elif [ -z "${RESOLVED_IP}" ]; then
        warn "برای دامنهٔ ${DOMAIN} هنوز رکورد A پیدا نشد. رکورد A را به IP همین سرور وصل کنید تا گواهی HTTPS صادر شود."
    fi
fi

# ۱۰) نصب باینری (اتمیک، با نسخهٔ قبلی برای برگشت) ------------------------------
if systemctl is-active --quiet whiteprivatedns 2>/dev/null; then
    die "سرویس قدیمی whiteprivatedns روی این سرور فعال است و پورت‌ها را گرفته است. اول آن را متوقف کنید (systemctl stop whiteprivatedns) و بعد دوباره اجرا کنید."
fi
# دایرکتوری runtime قدیمیِ root اگر بماند، سرویس با کاربر اختصاصی بالا نمی‌آید.
# فقط وقتی هیچ سرویسی فعال نیست پاک می‌شود (tmpfs است و دادهٔ ماندگار ندارد).
if [ -d /run/whiteprivatedns ] && ! systemctl is-active --quiet "${SERVICE_NAME}" 2>/dev/null; then
    rm -rf /run/whiteprivatedns
fi

stop_verified "${SERVICE_NAME}" \
    || die "سرویس پنل متوقف نشد؛ باینری جایگزین نشد. وضعیت را ببینید: systemctl status ${SERVICE_NAME}"
if [ -n "${BACKUP_DIR}" ]; then
    ok "بکاپ قبل از آپدیت گرفته شد: ${BACKUP_DIR} (محلی و رمزنشده؛ ارسالش نکنید)"
fi
safe_copy "${TMP_BIN}" "${INSTALL_DIR}/rmd-panel" 0755 \
    || die "نصب باینری پنل ثبت نشد؛ برگشت به نسخهٔ قبلی انجام می‌شود."
TXN_BINARY_REPLACED=1
# symlink اتمیک: ساخت لینک موقت و rename روی مقصد.
ln -sfn "${INSTALL_DIR}/rmd-panel" /usr/local/bin/.rmd-panel.tmp \
    && mv -Tf /usr/local/bin/.rmd-panel.tmp /usr/local/bin/rmd-panel \
    || ln -sf "${INSTALL_DIR}/rmd-panel" /usr/local/bin/rmd-panel
ok "باینری پنل نصب شد: ${INSTALL_DIR}/rmd-panel"

# ۱۱) سرویس systemd --------------------------------------------------------------
# سوکت کنترلی مسیر ثابت /run/whiteprivatedns دارد؛ systemd آن را با مالک
# کاربر سرویس و mode دقیق 0700 می‌سازد تا با کاربر اختصاصی سازگار باشد.
# یونیت فعلی قبل از بازنویسی در مسیر فقط‌روت نگه داشته می‌شود تا اگر
# daemon-reload یا restart نسخهٔ جدید شکست خورد، rollback یونیت قبلی
# را هم برگرداند (بدون دنبال‌کردن symlink؛ نگاه کنید به save_prev_unit).
save_prev_unit
# یونیت symlink هم با فایل معمولی جایگزین می‌شود تا نوشتن روت از روی
# لینک روی فایل دیگری ننویسد.
cat > "${UNIT_FILE}.new" <<EOF
[Unit]
Description=RMD PANEL — single open-source panel
After=network.target network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${SERVICE_USER}
Group=${SERVICE_USER}
WorkingDirectory=${INSTALL_DIR}
RuntimeDirectory=whiteprivatedns
RuntimeDirectoryMode=0700
EnvironmentFile=${ENV_FILE}
ExecStart=${INSTALL_DIR}/rmd-panel -daemon -config ${INSTALL_DIR}/config.json -db ${INSTALL_DIR}/data.db -key ${INSTALL_DIR}/master.key
Restart=always
RestartSec=3s
TimeoutStopSec=15s
SyslogIdentifier=${SERVICE_NAME}
LimitNOFILE=65535
OOMPolicy=continue
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
ProtectSystem=strict
ReadWritePaths=${INSTALL_DIR}
ProtectHome=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
EOF
chmod 0644 "${UNIT_FILE}.new"
atomic_replace "${UNIT_FILE}.new" "${UNIT_FILE}" \
    || die "یونیت systemd پنل ثبت نشد؛ برگشت به نسخهٔ قبلی انجام می‌شود."
write_update_helper

# شکست daemon-reload یا restart هم مثل بالا نیامدن نسخهٔ جدید است:
# سرویس قبلی نباید خاموش بماند؛ rollback باینری/یونیت قبلی را برمی‌گرداند
# و سرویس قبلی را دوباره فعال می‌کند، بعد نصب با خطای روشن تمام می‌شود.
if ! systemctl daemon-reload; then
    if [ -f "${INSTALL_DIR}/rmd-panel.prev" ]; then
        warn "daemon-reload ناموفق بود؛ برگشت خودکار به نسخهٔ قبلی (rollback)…"
        if rollback_previous_panel; then
            disarm_txn
            die "آپدیت ناموفق بود (daemon-reload) و پنل به نسخهٔ قبلی برگشت و الان فعال است. باینری و یونیت قبلی برگشتند، ولی نسخهٔ جدید ممکن است پیش از شکست، داده را تغییر یا migrate کرده باشد؛ بکاپ قبل از آپدیت در ${INSTALL_DIR}/backups/ هست و وضعیت پنل و لاگ را بررسی کنید. متن لاگ را برای پشتیبانی بفرستید: journalctl -u ${SERVICE_NAME} -n 80 --no-pager"
        fi
        disarm_txn
        die "آپدیت ناموفق بود (daemon-reload) و نسخهٔ قبلی هم فعال نشد. لاگ را ببینید: journalctl -u ${SERVICE_NAME} -n 80 --no-pager — بکاپ قبل از آپدیت در ${INSTALL_DIR}/backups/ هست؛ چیزی را دستی پاک نکنید و به پشتیبانی پیام دهید."
    fi
    die "daemon-reload ناموفق بود و نصب کامل نشد. لاگ را ببینید: journalctl -u ${SERVICE_NAME} -n 80 --no-pager — بعد از رفع علت، همین دستور را دوباره اجرا کنید."
fi
enable_or_warn "${SERVICE_NAME}"
# Boot check + watcher for in-panel update requests. Enabling
# the oneshot itself makes a request left by a power cut apply
# at boot even if the path unit somehow missed it.
enable_or_warn "rmd-panel-update.path"
enable_or_warn "rmd-panel-update.service"
systemctl start rmd-panel-update.path >/dev/null 2>&1 || true
if ! systemctl restart "${SERVICE_NAME}"; then
    if [ -f "${INSTALL_DIR}/rmd-panel.prev" ]; then
        warn "restart نسخهٔ جدید ناموفق بود؛ برگشت خودکار به نسخهٔ قبلی (rollback)…"
        if rollback_previous_panel; then
            disarm_txn
            die "آپدیت ناموفق بود (restart) و پنل به نسخهٔ قبلی برگشت و الان فعال است. باینری و یونیت قبلی برگشتند، ولی نسخهٔ جدید ممکن است پیش از شکست، داده را تغییر یا migrate کرده باشد؛ بکاپ قبل از آپدیت در ${INSTALL_DIR}/backups/ هست و وضعیت پنل و لاگ را بررسی کنید. متن لاگ را برای پشتیبانی بفرستید: journalctl -u ${SERVICE_NAME} -n 80 --no-pager"
        fi
        disarm_txn
        die "آپدیت ناموفق بود (restart) و نسخهٔ قبلی هم فعال نشد. لاگ را ببینید: journalctl -u ${SERVICE_NAME} -n 80 --no-pager — بکاپ قبل از آپدیت در ${INSTALL_DIR}/backups/ هست؛ چیزی را دستی پاک نکنید و به پشتیبانی پیام دهید."
    fi
    die "شروع سرویس ناموفق بود. لاگ را ببینید: journalctl -u ${SERVICE_NAME} -n 50 --no-pager"
fi

# ۱۲) بررسی سلامت ----------------------------------------------------------------
# Health = panel port answering on loopback within a deadline that
# covers the daemon's synchronous pre-listen work (IP-certificate
# issuance up to 90s, domain issuance up to 5 minutes, slow
# migration on a 1-core/low-RAM server). The old fixed 20-attempt
# (~25s with service_stays_up) probe rolled back healthy updates
# whenever issuance took longer: the process stayed "active" the
# whole time, the port simply was not bound yet. panel_health_check
# also probes the daemon's real DB port (a port changed in the
# panel wins over config.json) and fails fast on a dead unit.
PANEL_ANSWERED=0
if panel_health_check; then
    PANEL_ANSWERED=1
    if [ "${IP_MODE}" = "1" ]; then
        ok "پنل روی پورت ${PANEL_PORT} جواب می‌دهد و روی همهٔ اینترفیس‌ها گوش می‌دهد؛ با IP سرور باز می‌شود."
    fi
fi
if [ "${PANEL_ANSWERED}" != "1" ]; then
    case "${HEALTH_RESULT:-}" in
        loopback)
            HEALTH_WHY="پنل فقط روی loopback جواب می‌دهد و با IP سرور باز نمی‌شود (تنظیم TLS ذخیره‌شده در دیتابیس نه دامنه دارد نه حالت IP)" ;;
        failed)
            HEALTH_WHY="سرویس پنل از کار افتاد" ;;
        *)
            HEALTH_WHY="پنل روی پورت ${PANEL_PORT:-نامشخص} در مهلت بررسی سلامت جواب نداد" ;;
    esac
    if [ -f "${INSTALL_DIR}/rmd-panel.prev" ] \
        && [ ! -L "${INSTALL_DIR}/rmd-panel.prev" ]; then
        warn "${HEALTH_WHY}؛ برگشت خودکار به نسخهٔ قبلی (rollback)…"
        if rollback_previous_panel; then
            disarm_txn
            die "آپدیت ناموفق بود (${HEALTH_WHY}) و پنل به نسخهٔ قبلی برگشت و الان فعال است. باینری و یونیت قبلی برگشتند، ولی نسخهٔ جدید ممکن است پیش از شکست، داده را تغییر یا migrate کرده باشد؛ بکاپ قبل از آپدیت در ${INSTALL_DIR}/backups/ هست و وضعیت پنل و لاگ را بررسی کنید. لاگ: journalctl -u ${SERVICE_NAME} -n 80 --no-pager"
        fi
        disarm_txn
        die "آپدیت ناموفق بود (${HEALTH_WHY}) و نسخهٔ قبلی هم فعال نشد. لاگ: journalctl -u ${SERVICE_NAME} -n 80 --no-pager — بکاپ در ${INSTALL_DIR}/backups/ هست؛ چیزی را دستی پاک نکنید و به پشتیبانی پیام دهید."
    fi
    die "${HEALTH_WHY} و نصب کامل نشد. لاگ را ببینید: journalctl -u ${SERVICE_NAME} -n 50 --no-pager — اگر خطای گواهی/دامنه بود، رکورد A و بازبودن پورت ۸۰ را بررسی کنید."
fi
ok "سرویس RMD PANEL فعال است و پنل روی پورت ${PANEL_PORT} جواب می‌دهد."
# Round 19: web health alone is not node health. Prove the
# default node's DNS/SNI engine too (or that it is deliberately
# off for a separate node); a failure is an explicit warning
# repeated in the final summary, never a silent success.
DEFAULT_NODE_HEALTH_WARN=0
if ! panel_default_node_health; then
    DEFAULT_NODE_HEALTH_WARN=1
fi
# Prune only after the new version proved healthy, keep current + 2,
# and never recurse through a planted symlink.
if [ -n "${BACKUP_DIR}" ] && [ -d "${INSTALL_DIR}/backups" ] \
    && [ ! -L "${INSTALL_DIR}/backups" ]; then
    # shellcheck disable=SC2012
    ls -1dt "${INSTALL_DIR}/backups"/pre-update-* 2>/dev/null \
        | grep -vxF "${BACKUP_DIR}" | tail -n +3 \
        | while IFS= read -r old_backup; do
            case "${old_backup}" in
                *"/../"*|*"/..") : ;; # newline-in-name injection
                "${INSTALL_DIR}/backups/pre-update-"*)
                    if [ -L "${old_backup}" ]; then
                        rm -f "${old_backup}"
                    elif [ -d "${old_backup}" ]; then
                        rm -rf "${old_backup}"
                    fi
                    ;;
            esac
        done || true
fi
# Explicit domain/IP change on an existing install: the one-shot
# tls-mode.desired marker (section 6c) is what makes it real, since
# the DB tls record wins over config.json. Health already proved
# the panel answers; a consumed marker therefore means the stored
# record now matches the requested mode. The certificate probe is
# NOT the success criterion: before issuance lands the panel may
# answer HTTP or with the previous certificate, and rolling back a
# change that did apply was the old bug. Only an unconsumed marker
# is a real failure (old binary, or the DB write failed): restore
# the pre-update config, drop the marker so it cannot apply later
# out of nowhere, and fail with the clear cause.
if [ "${FRESH_INSTALL}" = "0" ] \
    && { [ -n "${EXPLICIT_DOMAIN}" ] || [ "${EXPLICIT_IP}" = "1" ] \
         || [ "${LEGACY_TLS_RESCUE}" = "1" ]; }; then
    if [ -e "${INSTALL_DIR}/tls-mode.desired" ] \
        || [ -L "${INSTALL_DIR}/tls-mode.desired" ]; then
        if [ -n "${BACKUP_DIR}" ] && [ -f "${BACKUP_DIR}/config.json" ]; then
            safe_copy "${BACKUP_DIR}/config.json" \
                "${INSTALL_DIR}/config.json" 0600 \
                "${SERVICE_USER}:${SERVICE_USER}" 2>/dev/null || true
        fi
        rm -f "${INSTALL_DIR}/tls-mode.desired"
        disarm_txn
        die "تغییر دامنه/حالت IP اعمال نشد: پنل سالم و جواب می‌دهد ولی مارکر حالت TLS مصرف نشد (باینری پنل قدیمی است یا نوشتن دیتابیس ناموفق بود). کانفیگ به حالت قبلی برگشت و مارکر حذف شد تا بعداً غافلگیرانه اعمال نشود. لاگ را ببینید: journalctl -u ${SERVICE_NAME} -n 80 --no-pager — بعد از رفع علت، همین دستور را دوباره اجرا کنید یا از CLI بزنید: rmd domain <دامنه> / rmd ip"
    fi
    _tls_real="$(probe_tls_mode "${PANEL_PORT}")"
    if [ "${IP_MODE}" != "1" ] \
        && [ "${_tls_real}" != "domain:${DOMAIN}" ] \
        && [ "${_tls_real}" != "domain:*.${DOMAIN#*.}" ]; then
        warn "دامنهٔ «${DOMAIN}» روی دیتابیس پنل اعمال شد و صدور گواهی HTTPS خودکار شروع شده است؛ تا صدور ممکن است پنل موقت با HTTP یا گواهی قبلی جواب بدهد. رکورد A دامنه باید به IP همین سرور اشاره کند و پورت ۸۰ باز باشد؛ آدرس واقعی را با rmd show-info بررسی کنید."
    elif [ "${IP_MODE}" = "1" ]; then
        ok "حالت IP روی دیتابیس پنل اعمال شد؛ گواهی IP خودکار گرفته می‌شود و تا صدور پنل با HTTP بالا است (پورت 80 باز باشد)."
    else
        ok "دامنهٔ «${DOMAIN}» روی دیتابیس پنل اعمال شد و پنل با گواهی همان دامنه جواب می‌دهد."
    fi
fi
# Health passed: the fresh attempt is complete. Mark healthy
# first (a kill between here and removal must not wipe a working
# panel on the next run), then remove the marker.
if [ "${FRESH_INSTALL}" = "1" ] && [ -f "${FRESH_MARKER}" ]; then
    sed -i 's/^stage=.*/stage=healthy/' "${FRESH_MARKER}" 2>/dev/null || true
    rm -f "${FRESH_MARKER}"
fi
disarm_txn

# در حالت IP بعد از شروع سرویس وضعیت گواهی IP خوانده می‌شود؛ اگر
# صدور در جریان است حداکثر حدود ۹۰ ثانیه صبر می‌شود تا آدرس پایانی
# همان https واقعی باشد، نه حدس. اگر نشد آدرس HTTP با علت چاپ می‌شود
# و تلاش خودکار باینری ادامه دارد.
IP_SCHEME="http"
IP_HOST="${PUBLIC_IP:-}"
if [ "${IP_MODE}" = "1" ]; then
    [ -n "${PUBLIC_IP:-}" ] || PUBLIC_IP="$(detect_public_ip)"
    IP_HOST="${PUBLIC_IP:-}"
    info "در حال بررسی وضعیت گواهی IP (اگر صدور در جریان باشد حداکثر حدود ۹۰ ثانیه صبر می‌شود)…"
    wait_for_ip_cert_status
    if [ "${IP_CERT_HTTPS}" = "true" ]; then
        IP_SCHEME="https"
    fi
    if [ "${IP_SCHEME}" = "https" ] && is_ipv4 "${IP_CERT_IP}"; then
        IP_HOST="${IP_CERT_IP}"
    fi
fi

# ۱۳) پیام پایانی -----------------------------------------------------------------
echo
info "════════════════════════════════════════════════════════════"
ok "نصب RMD PANEL تمام شد."
if [ "${DEFAULT_NODE_HEALTH_WARN:-0}" = "1" ]; then
    warn "هشدار: سلامت نود پیش‌فرض داخلی (DNS/SNI) تأیید نشد؛ پنل روی وب سالم است ولی کاربر نود پیش‌فرض ممکن است سرویس نگیرد. وضعیت نودها را در پنل و لاگ را بررسی کنید: journalctl -u ${SERVICE_NAME} -n 80 --no-pager"
fi
echo
if [ "${IP_MODE}" = "1" ]; then
    echo "  حالت نصب:          روی IP سرور (بدون دامنه، گواهی IP خودکار)"
    echo "  آدرس پنل:          ${IP_SCHEME}://${IP_HOST:-<IP-سرور>}:${PANEL_PORT}"
else
    echo "  دامنهٔ پنل:        ${DOMAIN}"
fi
echo "  پورت پنل:          ${PANEL_PORT}"
echo
# باکس اطلاعات ورود: آدرس کامل با مسیر مخفی واقعی از لاگ همین اجرا،
# نام کاربری و رمز؛ کاربر نباید برای ورود دنبال لاگ بگردد.
ADMIN_PATH="$(panel_admin_path)"; [ -n "${ADMIN_PATH}" ] || ADMIN_PATH="$(wait_admin_path)"
ACCESS_USERNAME="$(config_string admin_username)"
[ -n "${ACCESS_USERNAME}" ] || ACCESS_USERNAME="admin"
if [ "${FRESH_INSTALL}" = "1" ]; then
    ACCESS_PASSWORD="${GENERATED_ADMIN_PASSWORD}"
else
    ACCESS_PASSWORD="$(config_string admin_password)"
    case "${ACCESS_PASSWORD}" in
        ""|pbkdf2-sha256\$*|change-me*|*placeholder*) ACCESS_PASSWORD="" ;;
    esac
fi
if [ "${IP_MODE}" = "1" ]; then
    print_access_box "${IP_SCHEME}" "${IP_HOST:-<IP-سرور>}" "${PANEL_PORT}" "${ADMIN_PATH}" "${ACCESS_USERNAME}" "${ACCESS_PASSWORD}"
    print_ip_cert_status_lines
    echo
else
    print_access_box "https" "${DOMAIN}" "${PANEL_PORT}" "${ADMIN_PATH}" "${ACCESS_USERNAME}" "${ACCESS_PASSWORD}"
fi
echo "  قدم بعدی:"
if [ "${IP_MODE}" = "1" ]; then
    echo "  ۱) با آدرس و اطلاعات بالا وارد پنل شوید."
    echo "     گواهی IP خودکار گرفته و تمدید می‌شود (اعتبار هر گواهی حدود ۶ روز)؛"
    echo "     پورت 80 باید از اینترنت باز بماند. اگر صدور بالا ناموفق بود، پنل"
    echo "     موقت با HTTP می‌ماند و خودش دوره‌ای دوباره تلاش می‌کند (وضعیت: rmd status)."
    echo "     محدودیت تلگرام: وبهوک فقط پورت‌های 443/80/88/8443 را قبول می‌کند."
    case "${PANEL_PORT}" in
        443|80|88|8443)
            echo "     پورت فعلی پنل (${PANEL_PORT}) یکی از همین‌هاست و وبهوک روی IP می‌تواند وصل شود." ;;
        *)
            echo "     پورت فعلی پنل (${PANEL_PORT}) یکی از این‌ها نیست؛ برای وبهوک روی IP پورت پنل باید 8443 شود یا دامنه وصل شود." ;;
    esac
    echo "     مینی‌اپ روی https://IP ممکن است توسط تلگرام رد شود و دامنه مطمئن‌تر است."
    echo "     برای دامنه: رکورد A دامنه را به IP همین سرور وصل کنید، پورت 80 را باز"
    echo "     بگذارید و دوباره بزنید: sudo bash install-rmd-panel.sh --domain <دامنهٔ واقعی شما>"
else
    echo "  ۱) اگر گواهی HTTPS هنوز صادر نشده، چند دقیقه صبر کنید"
    echo "     (رکورد A دامنه باید به IP همین سرور اشاره کند و پورت ۸۰ باز باشد)،"
    echo "     بعد با آدرس و اطلاعات بالا وارد پنل شوید."
fi
if [ "${FRESH_INSTALL}" = "1" ]; then
    echo "  ۲) بلافاصله بعد از ورود، رمز را از داخل پنل عوض کنید."
else
    echo "  ۲) اگر رمز را قبلاً از داخل پنل عوض کرده‌اید، همان رمز تازه معتبر است."
fi
echo "  ۳) هر وقت اطلاعات ورود را خواستید، دوباره بزنید:"
echo "       sudo bash install-rmd-panel.sh --show-info"
echo "  ۴) از داخل پنل نودها را با کد یک‌بارمصرف وصل و تأیید کنید،"
echo "     نماینده و کاربر بسازید و ربات‌های فروش را تنظیم کنید."
echo
echo "  ۵) زبان پنل پیش‌فرض انگلیسی (EN) است؛ از داخل پنل فارسی (FA) هم می‌شود."
echo "     برند، شعار و رنگ نئون پنل و صفحهٔ اشتراک را از تنظیمات خودتان بگذارید."
echo "  ۶) بکاپ رمزگذاری‌شده را فعال کنید و رمز بکاپ را جدا نگه دارید."
echo
echo "  وضعیت سرویس:  systemctl status ${SERVICE_NAME}"
echo "  لاگ سرویس:    journalctl -u ${SERVICE_NAME} -f"
echo "  آپدیت:        اجرای دوبارهٔ همین دستور (با بکاپ و برگشت خودکار اگر خراب بود)"
echo "  انتقال سرور:  بکاپ رمزگذاری‌شده + نصب روی سرور جدید و برگرداندن بکاپ؛ رمز سرور نفرستید"
info "════════════════════════════════════════════════════════════"
# دستور مدیریت rmd به‌صورت اتمیک: دانلود در فایل موقت همان پوشه،
# بررسی syntax، بعد rename؛ دانلود ناقص دستور فعلی را خراب نمی‌کند.

# rmd_cli_version_newer <a> <b>: true iff a is strictly newer
# than b (vX.Y.Z, optional -prerelease; release > prerelease).
rmd_cli_version_newer() {
    local a="${1#v}" b="${2#v}" a_core b_core a_pre="" b_pre=""
    a_core="${a%%-*}"; b_core="${b%%-*}"
    case "${a}" in *-*) a_pre="${a#*-}" ;; esac
    case "${b}" in *-*) b_pre="${b#*-}" ;; esac
    local -a a_parts b_parts a_pre_parts b_pre_parts
    local IFS=.
    # shellcheck disable=SC2206
    a_parts=(${a_core}); b_parts=(${b_core})
    local i x y
    for i in 0 1 2; do
        x="${a_parts[$i]:-0}"; y="${b_parts[$i]:-0}"
        case "${x}" in ''|*[!0-9]*) return 1 ;; esac
        case "${y}" in ''|*[!0-9]*) return 1 ;; esac
        [ $((10#${x})) -gt $((10#${y})) ] && return 0
        [ $((10#${x})) -lt $((10#${y})) ] && return 1
    done
    if [ -z "${a_pre}" ] && [ -n "${b_pre}" ]; then return 0; fi
    if [ -n "${a_pre}" ] && [ -z "${b_pre}" ]; then return 1; fi
    if [ -z "${a_pre}" ] && [ -z "${b_pre}" ]; then return 1; fi
    # shellcheck disable=SC2206
    a_pre_parts=(${a_pre}); b_pre_parts=(${b_pre})
    local n="${#a_pre_parts[@]}"
    [ "${#b_pre_parts[@]}" -gt "${n}" ] && n="${#b_pre_parts[@]}"
    for ((i = 0; i < n; i++)); do
        x="${a_pre_parts[$i]:-}"; y="${b_pre_parts[$i]:-}"
        [ "${x}" = "${y}" ] && continue
        [ -z "${x}" ] && return 1
        [ -z "${y}" ] && return 0
        case "${x}" in *[!0-9]*) : ;; *)
            case "${y}" in *[!0-9]*) : ;; *)
                [ $((10#${x})) -gt $((10#${y})) ] && return 0
                return 1 ;;
            esac ;;
        esac
        [ "${x}" \> "${y}" ] && return 0
        return 1
    done
    return 1
}
# rmd_cli_installed_version <path>: the version stamp an
# installer wrote into the shared CLI, or empty (pre-stamp CLI).
rmd_cli_installed_version() {
    [ -f "$1" ] && [ ! -L "$1" ] || return 0
    sed -n 's/^# rmd-cli-version: \(v[0-9][0-9.]*\(-[A-Za-z0-9.-]*\)\?\)$/\1/p' "$1" 2>/dev/null | head -n 1
}
# rmd_cli_stamp_version <file> <tag>: record the release this
# CLI came from, right after the shebang (after checksum
# verification, so the stamp never affects the verified bytes).
rmd_cli_stamp_version() {
    local stamped="$1.stamped"
    { head -n 1 "$1"
      printf '# rmd-cli-version: %s\n' "$2"
      tail -n +2 "$1"
    } > "${stamped}" || { rm -f "${stamped}"; return 1; }
    chmod 0755 "${stamped}"
    mv -f "${stamped}" "$1"
}

install_rmd_cli() {
    # Pin the CLI to the release this operation installed
    # (round 8): fetching rmd.sh + SHA256SUMS.txt from
    # "latest" could pair a newer CLI with the panel binary
    # just installed (or race a release flip between the two
    # fetches). One tag, one sums fetch, both files from it.
    local tag="${EXPECTED_PANEL_VERSION:-}"
    if [ -z "${tag}" ] && [ -f "${INSTALL_DIR}/rmd-panel" ]; then
        tag="$(binary_version_as_service "${INSTALL_DIR}/rmd-panel")"
    fi
    case "${tag}" in
        v[0-9]*.[0-9]*.[0-9]*) : ;;
        *) return 1 ;;
    esac
    # Never downgrade the shared CLI (round 15).
    local existing_cli_version
    existing_cli_version="$(rmd_cli_installed_version /usr/local/bin/rmd)"
    if [ -n "${existing_cli_version}" ] \
        && rmd_cli_version_newer "${existing_cli_version}" "${tag}"; then
        echo "دستور مدیریت rmd موجود (${existing_cli_version}) از نسخهٔ این نصب (${tag}) تازه‌تر است و دست نخورد."
        return 0
    fi
    local base="https://github.com/RMDxRambod/RMD-Panel/releases/download/${tag}"
    local tmp="" sums="" want="" got=""
    tmp="$(mktemp /usr/local/bin/.rmd.XXXXXX 2>/dev/null || true)"
    [ -n "${tmp}" ] || return 1
    sums="$(mktemp /tmp/.rmd-sums.XXXXXX 2>/dev/null || true)"
    if [ -n "${sums}" ] \
        && curl -fsSL --connect-timeout 10 --max-time 120 --max-filesize 1048576 --proto '=https' --proto-redir '=https' "${base}/SHA256SUMS.txt" -o "${sums}" 2>/dev/null; then
        want="$(awk '{ f=$2; sub(/^\*/, "", f); sub(/^\.\//, "", f); if (f == "rmd.sh") print $1 }' "${sums}")"
    fi
    [ -n "${sums}" ] && rm -f "${sums}"
    if curl -fsSL --connect-timeout 10 --max-time 120 --max-filesize 1048576 --proto '=https' --proto-redir '=https' "${base}/rmd.sh" -o "${tmp}" 2>/dev/null \
        && [ -s "${tmp}" ] && bash -n "${tmp}" 2>/dev/null \
        && [ "${#want}" -eq 64 ] \
        && got="$(sha256sum "${tmp}" | awk '{print $1}')" \
        && [ "${got}" = "${want}" ]; then
        chmod 0755 "${tmp}"
        rmd_cli_stamp_version "${tmp}" "${tag}" || { rm -f "${tmp}"; return 1; }
        bash -n "${tmp}" 2>/dev/null || { rm -f "${tmp}"; return 1; }
        if mv -f "${tmp}" /usr/local/bin/rmd; then
            echo 'دستور مدیریت: rmd'
            return 0
        fi
    fi
    rm -f "${tmp}"
    return 1
}
install_rmd_cli || warn "دستور مدیریت rmd نصب/به‌روز نشد (دانلود ناموفق)؛ نسخهٔ قبلی اگر بود دست نخورد. پنل نصب شده است و بعداً با اجرای دوبارهٔ نصب‌کننده دستور rmd هم می‌آید."
