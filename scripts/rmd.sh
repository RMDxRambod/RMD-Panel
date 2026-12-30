#!/usr/bin/env bash
# RMD PANEL management CLI — run `rmd` for the Persian menu.
# rmd-cli-version: stamped by the installer with its release tag;
# an older installer must never downgrade a newer shared CLI.
set -u
PANEL_DIR="${RMD_PANEL_DIR:-/opt/rmd-panel}"
CONFIG="$PANEL_DIR/config.json"
REL="https://github.com/RMDxRambod/RMD-Panel/releases/latest/download"
CTRL_SOCK="${RMD_CTRL_SOCK:-/run/whiteprivatedns/control.sock}"
OPT_DIR="${RMD_OPT_DIR:-/opt}"
BIN_DIR="${RMD_BIN_DIR:-/usr/local/bin}"
SYSTEMD_DIR="${RMD_SYSTEMD_DIR:-/etc/systemd/system}"
RESOLV_CONF="${RMD_RESOLV_CONF:-/etc/resolv.conf}"
RESOLVED_DROPIN="${RMD_RESOLVED_DROPIN:-/etc/systemd/resolved.conf.d/rmd-panel.conf}"
ETC_DIR="${RMD_ETC_DIR:-/etc}"
# وضعیت گواهی IP را خود باینری اینجا می‌نویسد (قرارداد ثابت با باینری):
# ip, state (valid|pending|failed|disabled), https, not_after,
# last_attempt_at, last_error_fa, next_retry_at.
# Round 13: one ACME dir -- <panel>/certs/acme, where the
# daemon (config-derived) writes it, inside ReadWritePaths.
IP_CERT_STATUS_FILE="${RMD_IP_CERT_STATUS_FILE:-$PANEL_DIR/certs/acme/ip-cert-status.json}"
CLI_LOCK_HELD=0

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
# One mutating rmd operation at a time (update/backup/port/domain/
# uninstall/...): two terminals must not interleave restart and
# config restore. Read-only commands never lock.
# Transaction rollback traps (round 16): backup, port change
# and domain change mutate live state (panel stopped, new port
# persisted, config+marker rewritten) and only rolled back on
# handled failures -- a Ctrl-C / SIGTERM in between left the
# panel stopped, on a bad port, or with a half-applied domain.
# Arm a rollback function before the mutation; the signal
# handler runs it once, then exits with the signal's code.
RMD_TXN_FN=""
RMD_TXN_RUNNING=0
rmd_txn_arm() { # rmd_txn_arm <rollback-function>
  RMD_TXN_FN="$1"
  RMD_TXN_RUNNING=0
  trap 'rmd_txn_signal INT' INT
  trap 'rmd_txn_signal TERM' TERM
}
rmd_txn_disarm() {
  RMD_TXN_FN=""
  trap - INT TERM
}
rmd_txn_signal() { # rmd_txn_signal <INT|TERM>
  local sig="$1" fn="$RMD_TXN_FN"
  trap - INT TERM
  RMD_TXN_FN=""
  if [ -n "$fn" ] && [ "$RMD_TXN_RUNNING" != "1" ]; then
    RMD_TXN_RUNNING=1
    echo "عملیات قطع شد ($sig)؛ برگشت خودکار به وضعیت قبلی…" >&2
    "$fn" || true
  fi
  if [ "$sig" = "INT" ]; then
    exit 130
  fi
  exit 143
}

acquire_cli_lock() {
  [ "$CLI_LOCK_HELD" = "1" ] && return 0
  CLI_LOCK_HELD=1
  # Shared per-install lock with installer/helper/restore —
  # a CLI-only lock let `rmd update`/backup/uninstall interleave
  # with a helper or manual installer run on the same panel.
  local lock_file="${RMD_LOCK_FILE:-/run/lock/rmd-panel-install.lock}"
  # Round 15: never continue without the lock. A symlinked,
  # foreign-owned or unwritable lock path, or a missing flock,
  # stops the operation before anything changes.
  if ! command -v flock >/dev/null 2>&1; then
    echo "خطا: flock روی این سرور نیست و قفل عملیات ممکن نیست؛ چیزی تغییر نکرد. پکیج util-linux را نصب کنید و دوباره اجرا کنید." >&2
    exit 1
  fi
  if ! secure_lock_open 9 "$lock_file" root; then
    echo "خطا: فایل قفل $lock_file امن نیست (symlink، مالک/مجوز نامعتبر یا غیرقابل‌نوشتن) و عملیات بدون قفل ادامه پیدا نمی‌کند؛ چیزی تغییر نکرد. دستور را با sudo اجرا کنید و اگر symlink است خودتان حذفش کنید." >&2
    exit 1
  fi
  if ! flock -n 9; then
    echo "یک عملیات دیگر rmd همین حالا در حال اجراست؛ صبر کنید تمام شود و دوباره اجرا کنید. چیزی تغییر نکرد." >&2
    exit 1
  fi
}

# Talk to the running daemon over its root-local control socket.
# The database wins over config.json after first boot, so editing
# the file alone never changed the password/port; these calls do.
# Secret travels via environment, never argv.
control_call() { # method path ; JSON body on stdin
  [ -S "$CTRL_SOCK" ] || { echo "پنل در حال اجرا نیست (سوکت کنترلی نیست)؛ اول rmd start بزنید." >&2; return 1; }
  local body; body=$(cat)
  RMD_CTRL_BODY="$body" RMD_CTRL_METHOD="$1" RMD_CTRL_PATH="$2" \
    RMD_CTRL_SOCK="$CTRL_SOCK" python3 - <<'PYEOF'
import json, os, socket, sys
body = os.environ.get("RMD_CTRL_BODY", "").encode()
req = ("%s %s HTTP/1.1\r\nHost: localhost\r\n"
       "X-WhitePrivateDns-Control-Version: v1\r\n"
       "Content-Type: application/json\r\n"
       "Content-Length: %d\r\nConnection: close\r\n\r\n"
       % (os.environ["RMD_CTRL_METHOD"], os.environ["RMD_CTRL_PATH"],
          len(body))).encode() + body
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(10)
try:
    sock.connect(os.environ["RMD_CTRL_SOCK"])
    sock.sendall(req)
    data = b""
    while True:
        chunk = sock.recv(65536)
        if not chunk:
            break
        data += chunk
except OSError as exc:
    print("ارتباط با پنل ناموفق بود: %s" % exc, file=sys.stderr)
    raise SystemExit(1)
head, _, payload = data.partition(b"\r\n\r\n")
status = int(head.split(b" ")[1]) if b" " in head else 0
if 200 <= status < 300:
    raise SystemExit(0)
msg = payload.decode("utf-8", "replace").strip()
try:
    msg = json.loads(msg).get("message") or msg
except Exception:
    pass
print("پنل رد کرد (%d): %s" % (status, msg[:300]), file=sys.stderr)
raise SystemExit(1)
PYEOF
}
# GET /v1/settings from the running daemon (real, database-backed values:
# web_port, admin_username, admin_path, public_ip). Prints JSON or fails
# quietly when the daemon is down so callers can fall back to config.json.
control_settings() {
  [ -S "$CTRL_SOCK" ] || return 1
  RMD_CTRL_SOCK="$CTRL_SOCK" python3 - <<'PYEOF' 2>/dev/null
import os, socket, sys
req = (b"GET /v1/settings HTTP/1.1\r\nHost: localhost\r\n"
       b"X-WhitePrivateDns-Control-Version: v1\r\n"
       b"Content-Length: 0\r\nConnection: close\r\n\r\n")
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(5)
try:
    sock.connect(os.environ["RMD_CTRL_SOCK"])
    sock.sendall(req)
    data = b""
    while True:
        chunk = sock.recv(65536)
        if not chunk:
            break
        data += chunk
except OSError:
    raise SystemExit(1)
head, _, payload = data.partition(b"\r\n\r\n")
status = int(head.split(b" ")[1]) if b" " in head else 0
if not 200 <= status < 300:
    raise SystemExit(1)
sys.stdout.write(payload.decode("utf-8", "replace"))
PYEOF
}
reset_password() {
  acquire_cli_lock
  [ -n "$1" ] || { echo "رمز نمی‌تواند خالی باشد." >&2; return 1; }
  user=$(python3 - "$CONFIG" <<'PYEOF'
import json, sys
try:
    print(json.load(open(sys.argv[1])).get("server", {})
          .get("admin_username") or "admin")
except Exception:
    print("admin")
PYEOF
)
  RMD_NEW_PASS="$1" RMD_ADMIN_USER="$user" python3 -c '
import json, os, sys
sys.stdout.write(json.dumps({"username": os.environ["RMD_ADMIN_USER"],
                             "password": os.environ["RMD_NEW_PASS"]}))' \
    | control_call POST /v1/admin/reset || return 1
  echo "رمز عوض شد و نشست‌های قبلی باطل شدند."
}
# Panel port the daemon really serves: DB (control socket) wins
# over config.json. Prints nothing when unknown.
panel_real_port() {
  local settings port=""
  settings=$(control_settings 2>/dev/null || true)
  if [ -n "$settings" ]; then
    port=$(printf '%s' "$settings" | python3 -c '
import json, sys
try:
    print(int(json.load(sys.stdin).get("web_port") or 0) or "")
except Exception:
    print("")' 2>/dev/null)
  fi
  if [ -z "$port" ] && [ -f "$CONFIG" ]; then
    port=$(sed -n 's/.*"web_port":[[:space:]]*\([0-9]*\).*/\1/p' "$CONFIG" | head -n 1)
  fi
  case "$port" in ''|*[!0-9]*) return 0 ;; esac
  [ "$port" -ge 1 ] && [ "$port" -le 65535 ] && printf '%s' "$port"
}
# Identity probe: the panel's version endpoint under the hidden
# admin path must answer 200 with the v2 identity. Any HTTP
# answer (foreign process, panel 500) used to count as healthy.
panel_identity_probe() { # panel_identity_probe <port>
  local port="$1" admin="" settings out code body
  settings=$(control_settings 2>/dev/null || true)
  if [ -n "$settings" ]; then
    admin=$(printf '%s' "$settings" | python3 -c '
import json, sys
try:
    print(json.load(sys.stdin).get("admin_path") or "")
except Exception:
    print("")' 2>/dev/null)
  fi
  if [ -z "$admin" ] && [ -f "$PANEL_DIR/admin-path.txt" ]; then
    admin=$(head -n 1 "$PANEL_DIR/admin-path.txt" 2>/dev/null | tr -d '[:space:]')
  fi
  case "$admin" in *[!0-9a-f]*|"") return 1 ;; esac
  [ "${#admin}" -eq 16 ] || return 1
  local scheme
  for scheme in https http; do
    out=$(curl -gsk --connect-timeout 2 --max-time 3 \
      -w '\n%{http_code}' \
      "${scheme}://127.0.0.1:${port}/${admin}/api/v2/version" \
      2>/dev/null || true)
    code=$(printf '%s' "$out" | tail -n 1)
    [ "$code" = "200" ] || continue
    body=$(printf '%s' "$out" | sed '$d')
    case "$body" in
      *'"api":"v2"'*|*'"api": "v2"'*) return 0 ;;
    esac
  done
  return 1
}
# Listener owner: when ss reports the pid, it must be the unit's
# MainPID — another process on the port is not panel health.
panel_listener_owner_ok() { # panel_listener_owner_ok <port>
  local port="$1" main_pid line pid
  command -v ss >/dev/null 2>&1 || return 0
  main_pid=$(systemctl show rmd-panel --property=MainPID --value 2>/dev/null || true)
  case "$main_pid" in ''|*[!0-9]*|0) return 0 ;; esac
  line=$(ss -tlnp 2>/dev/null | grep -E "[:.]${port}[[:space:]]" | head -n 1 || true)
  [ -n "$line" ] || return 0
  pid=$(printf '%s' "$line" | grep -oE 'pid=[0-9]+' | head -n 1 | cut -d= -f2)
  [ -n "$pid" ] || return 0
  [ "$pid" = "$main_pid" ]
}
# Wait until the panel answers its identity endpoint on loopback,
# unit active, listener owned by the unit, several consecutive
# probes with the same MainPID. The daemon may spend up to 90s
# (IP certificate) or 5 minutes (domain certificate) in
# synchronous issuance BEFORE binding, while systemd already
# reports it active; a short probe would call a healthy panel
# dead. Deadline-based, fail-fast on a dead unit.
wait_panel_answer() { # wait_panel_answer <port>
  local port="$1" deadline inactive=0 consecutive=0 last_pid=""
  [ -n "$port" ] || return 1
  command -v curl >/dev/null 2>&1 || return 1
  local deadline_sec="${RMD_PANEL_HEALTH_DEADLINE_SEC:-390}"
  case "$deadline_sec" in ''|*[!0-9]*) deadline_sec=390 ;; esac
  deadline=$(( $(date +%s) + deadline_sec ))
  while :; do
    if command -v systemctl >/dev/null 2>&1 \
        && systemctl is-active --quiet rmd-panel 2>/dev/null; then
      inactive=0
      local main_pid
      main_pid=$(systemctl show rmd-panel --property=MainPID --value 2>/dev/null || true)
      if panel_identity_probe "$port" \
          && panel_listener_owner_ok "$port"; then
        if [ -n "$main_pid" ] && [ "$main_pid" != "0" ] \
            && [ -n "$last_pid" ] && [ "$main_pid" != "$last_pid" ]; then
          consecutive=0
        fi
        last_pid="$main_pid"
        consecutive=$((consecutive + 1))
        [ "$consecutive" -ge 3 ] && return 0
        sleep 1
        continue
      fi
      consecutive=0; last_pid=""
    else
      inactive=$((inactive + 1))
      consecutive=0; last_pid=""
      [ "$inactive" -ge 15 ] && return 1
    fi
    if command -v systemctl >/dev/null 2>&1 \
        && systemctl is-failed --quiet rmd-panel 2>/dev/null; then
      return 1
    fi
    [ "$(date +%s)" -ge "$deadline" ] && return 1
    sleep 2
  done
}
# TLS mode the running daemon ACTUALLY serves (DB tls record wins
# over config.json): domain:<san> | ip | http | unknown
probe_tls_mode() { # probe_tls_mode <port> [servername]
  local port="$1" san="" code=""
  [ -n "$port" ] || { printf 'unknown'; return 0; }
  # Bounded probe (round 15): s_client against a stalled TLS
  # listener used to hang forever while holding the CLI lock.
  # Without timeout(1) the openssl probe is skipped entirely.
  if command -v openssl >/dev/null 2>&1 \
      && command -v timeout >/dev/null 2>&1; then
    san=$(printf '' | timeout 5 openssl s_client -connect "127.0.0.1:${port}" \
        -servername "${2:-localhost}" 2>/dev/null \
        | timeout 5 openssl x509 -noout -ext subjectAltName 2>/dev/null \
        | tr ',' '\n' | sed -n 's/^[[:space:]]*DNS://p' | head -n 1)
    if [ -n "$san" ]; then
      printf 'domain:%s' "$(printf '%s' "$san" | tr '[:upper:]' '[:lower:]')"
      return 0
    fi
    if printf '' | timeout 5 openssl s_client -connect "127.0.0.1:${port}" \
        2>/dev/null | grep -q 'BEGIN CERTIFICATE'; then
      printf 'ip'
      return 0
    fi
  fi
  if command -v curl >/dev/null 2>&1; then
    code=$(curl -s -o /dev/null -w '%{http_code}' \
        --connect-timeout 2 --max-time 3 \
        "http://127.0.0.1:${port}/" 2>/dev/null || true)
    if [ -n "$code" ] && [ "$code" != "000" ]; then
      printf 'http'
      return 0
    fi
  fi
  printf 'unknown'
}
RMD_PORT_OLD=""
RMD_PORT_NEW=""
rmd_port_rollback() {
  RMD_TXN_RUNNING=1
  local old_port="$RMD_PORT_OLD" port="$RMD_PORT_NEW"
  if [ -z "$old_port" ]; then
    echo "پورت قبلی معلوم نیست و rollback خودکار ممکن نشد؛ لاگ را ببینید: journalctl -u rmd-panel -n 80 --no-pager" >&2
    rmd_txn_disarm
    return 1
  fi
  # The control socket may be down with the failed restart:
  # bring the daemon up once, then PUT the old port back.
  if ! printf '{"port":%s}' "$old_port" \
      | control_call PUT /v1/settings/panel-port 2>/dev/null; then
    systemctl restart rmd-panel 2>/dev/null || true
    sleep 2
    printf '{"port":%s}' "$old_port" \
      | control_call PUT /v1/settings/panel-port || {
        echo "rollback پورت ناموفق بود؛ پورت $port در دیتابیس مانده است. لاگ را ببینید: journalctl -u rmd-panel -n 80 --no-pager" >&2
        rmd_txn_disarm
        return 1
      }
  fi
  if systemctl restart rmd-panel 2>/dev/null \
      && wait_panel_answer "$old_port"; then
    echo "به پورت قبلی $old_port برگشت و پنل روی آن جواب می‌دهد؛ تغییر پورت انجام نشد." >&2
  else
    echo "پورت قبلی $old_port ثبت شد ولی پنل روی آن هم جواب نداد؛ لاگ را ببینید: journalctl -u rmd-panel -n 80 --no-pager" >&2
  fi
  rmd_txn_disarm
  return 1
}
set_port() {
  acquire_cli_lock
  case "$1" in ''|*[!0-9]*) echo "پورت نامعتبر است." >&2; return 1;; esac
  [ "$1" -ge 1 ] && [ "$1" -le 65535 ] || { echo "پورت نامعتبر است." >&2; return 1; }
  local port=$((10#$1)) old_port
  old_port=$(panel_real_port)
  if [ -n "$old_port" ] && [ "$port" = "$old_port" ]; then
    echo "پورت پنل همین حالا $port است؛ چیزی تغییر نکرد."
    return 0
  fi
  # Round 10: no hardcoded reserved list here. The old list
  # rejected 8080 (the panel's own default, bound by nothing
  # else) and rejected every service port unconditionally,
  # even when that service was disabled -- while the daemon's
  # ValidatePort allows a disabled service's port with a
  # warning and refuses only LIVE listeners, then ProbeBinds
  # for foreign holders, all BEFORE persisting. The CLI now
  # behaves exactly like the daemon: the PUT is the check, and
  # its refusal (printed by control_call) changes nothing.
  printf '{"port":%s}' "$port" | control_call PUT /v1/settings/panel-port || return 1
  # From here the new port is persisted: an interrupt must
  # roll back, not strand the panel on it (round 16).
  RMD_PORT_OLD="$old_port"
  RMD_PORT_NEW="$port"
  rmd_txn_arm rmd_port_rollback
  if systemctl restart rmd-panel 2>/dev/null; then
    echo "پورت پنل $port ثبت و پنل ری‌استارت شد؛ منتظر جواب پنل روی پورت تازه… (صدور گواهی ممکن است چند دقیقه طول بکشد)"
    if wait_panel_answer "$port"; then
      rmd_txn_disarm
      echo "پنل روی پورت $port جواب می‌دهد."
      return 0
    fi
    echo "پنل روی پورت تازهٔ $port جواب نداد؛ برگشت به پورت قبلی…" >&2
  else
    echo "ری‌استارت پنل روی پورت تازه ناموفق بود؛ برگشت به پورت قبلی…" >&2
  fi
  # Rollback (round 9): restore the previous port in the DB
  # and restart onto it, instead of leaving the bad port
  # persisted with the panel down.
  rmd_port_rollback
  return 1
}

svc() {
  acquire_cli_lock
  # Never swallow systemctl's own error or its exit code: a failed
  # start that prints one vague line and exits 0 reads as success to
  # both the operator and any script wrapping rmd.
  local rc=0
  systemctl "$1" "$2" || rc=$?
  if [ "$rc" -ne 0 ]; then
    echo "عملیات $1 روی سرویس $2 ناموفق بود (کد $rc)؛ وضعیت: systemctl status $2" >&2
    return "$rc"
  fi
}

# وضعیت واقعی هر اتصال panels[] هر نمونهٔ نود: از node.json همان نمونه و
# status.json سطح نمونه (panels[] داخلش) خوانده می‌شود؛ credential فقط
# بودنش بررسی می‌شود و هیچ رازی چاپ نمی‌شود.
node_status_lines() {
  RMD_OPT_DIR="$OPT_DIR" python3 - <<'PYEOF'
import glob, json, os, time

def as_str(value, default=""):
    return value if isinstance(value, str) and value else default

def as_num(value, default=0):
    if isinstance(value, bool):
        return default
    if isinstance(value, (int, float)):
        return value
    return default

opt = os.environ.get("RMD_OPT_DIR", "/opt")
found = False
for inst in sorted(glob.glob(os.path.join(opt, "rmd-node-*"))):
    cfg_path = os.path.join(inst, "node.json")
    if not os.path.isfile(cfg_path):
        continue
    found = True
    name = os.path.basename(inst)[len("rmd-node-"):]
    try:
        with open(cfg_path, encoding="utf-8") as fh:
            cfg = json.load(fh)
        if not isinstance(cfg, dict):
            raise ValueError("config is not an object")
    except Exception:
        print("نود %s: کانفیگ %s خوانده نشد (خراب است)؛ وضعیت اتصال‌ها نامشخص است."
              % (name, cfg_path))
        continue
    panels = cfg.get("panels")
    if not isinstance(panels, list):
        panels = []
    panels = [p for p in panels if isinstance(p, dict)]
    if not panels and as_str(cfg.get("panel_url")):
        panels = [{"name": name, "panel_url": cfg["panel_url"],
                   "data_dir": as_str(cfg.get("data_dir"),
                                      os.path.join(inst, "data"))}]
    data_dir = as_str(cfg.get("data_dir"), os.path.join(inst, "data"))
    if not os.path.isabs(data_dir):
        data_dir = os.path.join(inst, data_dir)
    status = {}
    try:
        with open(os.path.join(data_dir, "status.json"),
                  encoding="utf-8") as fh:
            loaded = json.load(fh)
        if isinstance(loaded, dict):
            status = loaded
    except Exception:
        status = {}
    by_name = {}
    entries = status.get("panels")
    if isinstance(entries, list):
        for entry in entries:
            if isinstance(entry, dict) and as_str(entry.get("name")):
                by_name[entry["name"]] = entry
    interval = as_num(cfg.get("heartbeat_interval_sec"), 30) or 30
    updated = as_num(status.get("updated_at"), 0)
    fresh = (not updated) or (time.time() - updated <= 3 * interval + 30)
    print("نمونهٔ نود %s: %d اتصال" % (name, len(panels)))
    if not panels:
        print("  └ هیچ اتصالی ثبت نشده است.")
    for panel in panels:
        pname = as_str(panel.get("name"), "?")
        purl = as_str(panel.get("panel_url"), "?")
        pdata = as_str(panel.get("data_dir"),
                       os.path.join(data_dir, "panels", pname))
        if not os.path.isabs(pdata):
            pdata = os.path.join(inst, pdata)
        join_file = as_str(panel.get("join_code_file"),
                           os.path.join(pdata, "join-code"))
        if not os.path.isabs(join_file):
            join_file = os.path.join(inst, join_file)
        joined = (os.path.isfile(os.path.join(pdata, "node-credential.json"))
                  or os.path.isfile(os.path.join(pdata, "credential.json"))
                  or (pname == name and os.path.isfile(
                      os.path.join(data_dir, "node-credential.json"))))
        has_code = False
        try:
            # Bounded read (round 13): existence of a code
            # needs a few bytes, never the whole file.
            with open(join_file, encoding="utf-8",
                      errors="replace") as fh:
                has_code = bool(fh.read(4096).strip())
        except Exception:
            has_code = False
        entry = by_name.get(pname)
        if entry and fresh and entry.get("serving") is True:
            state = "فعال (تأییدشده و در حال سرویس)"
        elif entry and fresh and as_str(entry.get("state")):
            state = {"serving": "فعال (تأییدشده و در حال سرویس)",
                      "pending_approval": "منتظر تأیید مدیر در پنل خودش",
                      "joining": "در حال اتصال به پنل خودش",
                      "unjoined": "هنوز وصل نشده"}.get(
                          entry["state"], entry["state"])
        elif joined:
            state = "وصل شده؛ تأیید/سرویس از status تازه معلوم نیست"
        elif has_code:
            state = "در حال اتصال به پنل خودش"
        else:
            state = "هنوز وصل نشده"
        print("  └ نود «%s» | پنل خودش: %s | وضعیت: %s" % (pname, purl, state))
if not found:
    print("نود: نمونه‌ای روی این سرور ثبت نشده است.")
PYEOF
}
# خط وضعیت گواهی IP از فایلی که باینری می‌نویسد؛ فقط وقتی فایل هست
# چاپ می‌شود (نصب دامنه‌ای یا نسخهٔ قدیمی چنین خطی ندارد). متن خطای
# فارسی باینری از نویسه‌های کنترلی پاک و کوتاه می‌شود.
ip_cert_status_line() {
  [ -f "$IP_CERT_STATUS_FILE" ] || return 0
  python3 - "$IP_CERT_STATUS_FILE" <<'PYEOF'
import json, sys
path = sys.argv[1]
try:
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
except Exception:
    print("گواهی IP: فایل وضعیت (%s) خوانده نشد (خراب است)؛ وضعیت نامشخص است."
          % path)
    raise SystemExit(0)
if not isinstance(data, dict):
    print("گواهی IP: فایل وضعیت (%s) قالب درستی ندارد؛ وضعیت نامشخص است."
          % path)
    raise SystemExit(0)
def clean(value, limit=300):
    text = str(value or "")
    text = "".join(ch for ch in text if ch >= " " and ch != "\x7f")
    return text.strip()[:limit]
state = clean(data.get("state"), 32)
https = data.get("https") is True
not_after = clean(data.get("not_after"), 64)
error = clean(data.get("last_error_fa"))
next_retry = clean(data.get("next_retry_at"), 64)
if https and state not in ("pending", "failed"):
    line = "گواهی IP: معتبر"
    if not_after:
        line += " تا %s" % not_after
    line += " (https روی IP فعال است؛ اعتبار هر گواهی حدود ۶ روز و تمدید خودکار است)"
    print(line)
elif state == "pending":
    if https:
        line = "گواهی IP: در حال تمدید؛ گواهی فعلی هنوز معتبر و https فعال است"
        if not_after:
            line += " (تا %s)" % not_after
        print(line)
    else:
        print("گواهی IP: در حال صدور؛ پنل فعلاً با HTTP بالا است و صدور خودکار ادامه دارد (پورت 80 باید از اینترنت باز باشد)")
elif state == "failed":
    line = "گواهی IP: صدور ناموفق"
    if error:
        line += "؛ علت: %s" % error
    if https:
        line += "؛ گواهی فعلی هنوز معتبر و https فعال است"
        if not_after:
            line += " (تا %s)" % not_after
    else:
        line += "؛ پنل فعلاً با HTTP بالا است (پورت 80 باید از اینترنت باز باشد و IP عمومی واقعی همین سرور باشد، نه NAT/خصوصی)"
    line += " و تلاش خودکار ادامه دارد"
    if next_retry:
        line += " (تلاش بعدی: %s)" % next_retry
    print(line)
elif state == "disabled":
    print("گواهی IP: غیرفعال است؛ پنل با HTTP روی IP بالا است (برای فعال‌شدن صدور، نصب‌کننده را با --ip دوباره اجرا کنید)")
elif state == "valid":
    print("گواهی IP: صادر شده ولی https روی پنل فعال نیست؛ پنل فعلاً با HTTP بالا است و تلاش خودکار ادامه دارد")
else:
    print("گواهی IP: وضعیت نامشخص است؛ پنل فعلاً با %s بالا است و صدور خودکار تلاش می‌شود"
          % ("https" if https else "HTTP"))
PYEOF
}
status_all() {
  echo "== وضعیت RMD =="
  if command -v systemctl >/dev/null 2>&1; then
    local panel_state
    panel_state=$(systemctl is-active rmd-panel 2>/dev/null || true)
    echo "پنل: ${panel_state:-نصب نیست}"
    local u
    for u in $(systemctl list-units 'rmd-node*' --no-legend 2>/dev/null | awk '{print $1}'); do
      echo "$u: $(systemctl is-active "$u" 2>/dev/null || echo نامشخص)"
    done
  else
    echo "پنل: systemctl نیست؛ وضعیت سرویس نامشخص است."
  fi
  # نود پیش‌فرض داخلی پنل: وضعیت واقعی از خود دیمن (سوکت کنترل)؛
  # اگر دیمن بالا نیست نامشخص گفته می‌شود، نه حدس از روی config.
  local dn_settings
  dn_settings=$(control_settings || true)
  if [ -n "${dn_settings}" ]; then
    printf '%s' "${dn_settings}" | python3 -c '
import json, sys
try:
    s = json.load(sys.stdin)
except Exception:
    s = {}
if s.get("default_node_enabled") and s.get("default_node_running"):
    print("نود پیش‌فرض داخلی: فعال و در حال اجرا (53/80/443 دست خود پنل است)")
elif s.get("default_node_enabled"):
    print("نود پیش‌فرض داخلی: فعال ولی موتور بالا نیست (پورت اشغال؟ از قسمت نودهای پنل بررسی کنید)")
elif "default_node_enabled" in s:
    print("نود پیش‌فرض داخلی: غیرفعال (53/80/443 برای نود جدا آزاد است؛ پنل بالا می‌ماند)")
else:
    print("نود پیش‌فرض داخلی: نامشخص (نسخهٔ قدیمی پنل)")
' 2>/dev/null || echo "نود پیش‌فرض داخلی: نامشخص"
  else
    echo "نود پیش‌فرض داخلی: نامشخص (دیمن پنل پاسخ نمی‌دهد)"
  fi
  ip_cert_status_line
  node_status_lines
}
admin_path_from_journal() {
  journalctl -u rmd-panel --no-pager -n 300 2>/dev/null \
    | grep -oE '/[0-9a-f]{16}/(dash|ui)/' | tail -n 1 | cut -d/ -f2 || true
}
# اطلاعات ورود واقعی: اول از دیمون در حال اجرا (دیتابیس)، وگرنه از
# config.json. مقدار ساختگی/جای‌نگهدار چاپ نمی‌شود؛ هرچه پیدا نشود
# خطای روشن است.
show_info() {
  local settings="" rc=0
  settings=$(control_settings || true)
  RMD_CTRL_SETTINGS="$settings" RMD_ADMIN_PATH_JOURNAL="$(admin_path_from_journal)" \
  RMD_PUBLIC_IP="${RMD_PUBLIC_IP:-}" \
  RMD_IP_CERT_STATUS_FILE="$IP_CERT_STATUS_FILE" python3 - "$CONFIG" <<'PYEOF' || rc=$?
import json, os, re, subprocess, sys

config_path = sys.argv[1]
cfg = {}
have_cfg = os.path.isfile(config_path)
if have_cfg:
    try:
        cfg = json.load(open(config_path, encoding="utf-8"))
    except Exception:
        print("کانفیگ پنل (%s) خوانده نشد؛ خراب است. چیزی نشان داده نمی‌شود."
              % config_path, file=sys.stderr)
        raise SystemExit(1)
settings = {}
raw = os.environ.get("RMD_CTRL_SETTINGS", "")
if raw:
    try:
        settings = json.loads(raw)
    except Exception:
        settings = {}
if not have_cfg and not settings:
    print("پنل نصب‌شده‌ای پیدا نشد (%s نیست و پنل هم در حال اجرا نیست). اول نصب کنید."
          % config_path, file=sys.stderr)
    raise SystemExit(1)
server = cfg.get("server", {}) if isinstance(cfg, dict) else {}
tls = cfg.get("tls", {}) if isinstance(cfg, dict) else {}
domain = str(tls.get("domain") or "").strip().lower()
ip_mode = bool(tls.get("ip_mode"))
example = (not domain or domain in ("localhost",)
           or any(bad in domain for bad in
                  ("example.com", "example.net", "example.org",
                   "yourdomain", "your-domain", "mydomain", "placeholder"))
           or domain.endswith((".example", ".test", ".invalid", ".local")))
port = settings.get("web_port") or server.get("web_port")
try:
    port = int(port)
    if not 1 <= port <= 65535:
        raise ValueError
except Exception:
    print("پورت پنل از کانفیگ/دیمون خوانده نشد؛ پنل را ری‌استارت کنید و دوباره بزنید: rmd show-info",
          file=sys.stderr)
    raise SystemExit(1)
username = settings.get("admin_username") or server.get("admin_username") or "admin"
admin_path = (settings.get("admin_path")
              or os.environ.get("RMD_ADMIN_PATH_JOURNAL", "")).strip("/")

def valid_ipv4(value):
    parts = str(value or "").split(".")
    return len(parts) == 4 and all(
        p.isdigit() and 0 <= int(p) <= 255 for p in parts)

if domain and not ip_mode and not example:
    scheme, host = "https", domain
else:
    # حالت IP: https فقط وقتی گواهی IP واقعاً فعال است (وضعیت باینری)؛
    # وگرنه آدرس HTTP فعلی چاپ می‌شود و خط وضعیت گواهی زیرش می‌آید.
    cert = {}
    try:
        with open(os.environ.get("RMD_IP_CERT_STATUS_FILE", ""),
                  encoding="utf-8") as fh:
            loaded = json.load(fh)
        if isinstance(loaded, dict):
            cert = loaded
    except Exception:
        cert = {}
    scheme = "https" if cert.get("https") is True else "http"
    host = ""
    # IP فایل وضعیت فقط وقتی مبنای آدرس است که گواهی برای همان IP
    # فعال باشد؛ در شکست صدور ممکن است IP خصوصی/NAT ثبت شده باشد.
    candidates = (cert.get("ip"),) if scheme == "https" else ()
    candidates += (settings.get("public_ip"), server.get("public_ip"),
                   os.environ.get("RMD_PUBLIC_IP"))
    for cand in candidates:
        if valid_ipv4(cand):
            host = cand
            break
    if not host:
        for cmd in (["ip", "-4", "route", "get", "1.1.1.1"],
                    ["hostname", "-I"]):
            try:
                out = subprocess.run(cmd, capture_output=True, text=True,
                                     timeout=3).stdout
            except Exception:
                continue
            for token in re.split(r"\s+", out):
                if valid_ipv4(token) and not token.startswith("127."):
                    host = token
                    break
            if host:
                break
    if not host:
        print("IP واقعی سرور پیدا نشد؛ اتصال شبکه را بررسی کنید و دوباره بزنید: rmd show-info",
              file=sys.stderr)
        raise SystemExit(1)
url = "%s://%s:%d" % (scheme, host, port)
if admin_path:
    url += "/%s/ui/" % admin_path
print("آدرس پنل: %s" % url)
if not admin_path:
    print("مسیر مخفی پنل پیدا نشد؛ سرویس را ری‌استارت کنید (rmd restart) و دوباره بزنید: rmd show-info",
          file=sys.stderr)
print("نام کاربری: %s" % username)
password = str(server.get("admin_password") or "")
if password and not password.startswith("pbkdf2-sha256$") \
        and not password.startswith("change-me") \
        and "placeholder" not in password:
    print("رمز ثبت‌شده در کانفیگ: %s" % password)
    print("اگر رمز را از داخل پنل عوض کرده‌اید، همان رمز تازه معتبر است.")
else:
    print("رمز عبور: رمز فعلی خودتان (از روی هش قابل بازیابی نیست؛ بازنشانی: rmd reset-password)")
PYEOF
  if [ "$rc" -eq 0 ] \
      && grep -Eq '"ip_mode"[[:space:]]*:[[:space:]]*true' "$CONFIG" 2>/dev/null; then
    ip_cert_status_line
  fi
  return "$rc"
}
valid_domain() {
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
  # IP به‌جای دامنه نیست؛ برای آن rmd ip هست.
  case "$d" in *[!0-9.]*) : ;; *) return 1 ;; esac
  local IFS=.
  for label in $d; do
    case "$label" in ""|-*|*-) return 1 ;; esac
    [ "${#label}" -le 63 ] || return 1
  done
  [ "${#d}" -le 253 ]
}
# مارکر یک‌بارمصرف حالت TLS کنار دیتابیس: رکورد tls دیتابیس بعد از
# بوت اول بر config.json مقدم است، پس ویرایش فایل به‌تنهایی دامنه را
# عوض نمی‌کرد. این مارکر دستور صریح اپراتور است؛ باینری در بوت
# بعدی آن را مصرف می‌کند، در دیتابیس persist می‌کند و حذفش می‌کند.
# مصرف‌شدن مارکر + جواب‌دادن پنل یعنی تغییر واقعاً اعمال شده است.
TLS_MODE_MARKER="$PANEL_DIR/tls-mode.desired"
# نوشتن اتمیک مارکر با مالکیت مالک config.json و mode 0600: دیمن با
# کاربر سرویس اجرا می‌شود و باید بتواند آن را بخواند و حذف کند؛
# rename روی symlink احتمالی هم خود لینک را جایگزین می‌کند، نه هدفش را.
write_tls_mode_marker() { # write_tls_mode_marker <domain:<domain>|ip>
  python3 - "$CONFIG" "$TLS_MODE_MARKER" "$1" <<'PYEOF'
import os, sys, tempfile
config, marker, content = sys.argv[1], sys.argv[2], sys.argv[3]
try:
    st = os.stat(config)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(marker) or ".",
                               prefix=".tls-mode-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.chown(tmp, st.st_uid, st.st_gid)
        os.chmod(tmp, 0o600)
        os.replace(tmp, marker)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    try:
        dfd = os.open(os.path.dirname(marker) or ".", os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError:
        pass
except Exception as exc:
    print("مارکر حالت TLS نوشته نشد (%s)." % exc, file=sys.stderr)
    raise SystemExit(1)
PYEOF
}
# حالت قبلی از روی بکاپ config: برای rollback بعد از ری‌استارت لازم
# است، چون مارکر تازه ممکن است مصرف و رکورد دیتابیس عوض شده باشد؛
# برگرداندن فایل به‌تنهایی دیتابیس را برنمی‌گرداند. خروجی خالی یعنی
# حالت قبلی نه دامنه بوده نه حالت IP (فقط loopback) و مارکری برایش
# نیست؛ آن‌وقت مارکر فعلی حذف می‌شود تا بعداً غافلگیرانه اعمال نشود.
tls_marker_for_config() { # tls_marker_for_config <config-path>
  local marker
  marker=$(python3 - "$1" <<'PYEOF' 2>/dev/null
import json, sys
try:
    with open(sys.argv[1], encoding="utf-8") as fh:
        cfg = json.load(fh)
    tls = cfg.get("tls") if isinstance(cfg, dict) else None
    if not isinstance(tls, dict):
        tls = {}
    domain = str(tls.get("domain") or "").strip().lower().rstrip(".")
    if domain:
        print("domain:" + domain)
    elif tls.get("ip_mode") is True:
        print("ip")
except Exception:
    pass
PYEOF
)
  case "$marker" in
    domain:*)
      if valid_domain "${marker#domain:}"; then
        printf '%s' "$marker"
      fi
      ;;
    ip) printf 'ip' ;;
  esac
}

# tls_marker_for_current: the daemon mirrors the REAL database
# TLS record into tls-mode.current at every boot (round 15).
# Reading it gives rollback the true previous state instead
# of a config guess. Same grammar as the desired marker,
# plus "none" (loopback-only).
tls_marker_for_current() {
  local current="$PANEL_DIR/tls-mode.current" value=""
  [ -f "$current" ] && [ ! -L "$current" ] || return 0
  value=$(head -c 512 "$current" 2>/dev/null | tr -d '[:space:]')
  case "$value" in
    domain:*)
      if valid_domain "${value#domain:}"; then
        printf '%s' "$value"
      fi
      ;;
    ip|none) printf '%s' "$value" ;;
  esac
}

# capture_prev_tls_marker <config-backup>: sets PREV_TLS_MARKER
# and PREV_TLS_SOURCE before a domain/IP change. Priority:
# the served certificate (probe) when it proves a domain the
# mirror does not know (panel-side change since last boot),
# then the database mirror, then the probe, and only as a
# last resort the config guess — named honestly in messages.
PREV_TLS_MARKER=""
PREV_TLS_SOURCE=""
capture_prev_tls_marker() {
  local backup="$1" mirror="" probe="" probe_marker="" port=""
  mirror=$(tls_marker_for_current)
  port=$(panel_real_port)
  if [ -n "$port" ]; then
    probe=$(probe_tls_mode "$port")
  fi
  case "$probe" in
    domain:*)
      if valid_domain "${probe#domain:}"; then
        probe_marker="$probe"
      fi
      ;;
    ip) probe_marker="ip" ;;
  esac
  PREV_TLS_MARKER=""
  PREV_TLS_SOURCE=""
  case "$probe_marker" in
    domain:*)
      if [ "$mirror" != "$probe_marker" ]; then
        PREV_TLS_MARKER="$probe_marker"
        PREV_TLS_SOURCE="probe"
        return 0
      fi
      ;;
  esac
  if [ -n "$mirror" ]; then
    PREV_TLS_MARKER="$mirror"
    PREV_TLS_SOURCE="db"
    return 0
  fi
  if [ -n "$probe_marker" ]; then
    PREV_TLS_MARKER="$probe_marker"
    PREV_TLS_SOURCE="probe"
    return 0
  fi
  PREV_TLS_MARKER=$(tls_marker_for_config "$backup")
  if [ -n "$PREV_TLS_MARKER" ]; then
    PREV_TLS_SOURCE="config"
  else
    PREV_TLS_SOURCE="unknown"
  fi
}
restore_config_backup() { # restore_config_backup <backup-path>
  # Round 14: preserve the service user's ownership (and
  # mode) of the live config. The mktemp+rename as root
  # used to leave config.json root:root 0600, so the daemon
  # could no longer read/rewrite it -- and the tls marker
  # written next inherited root ownership from the config,
  # so it could not be consumed either.
  local restore_tmp owner="" mode=""
  if [ -f "$CONFIG" ]; then
    owner=$(stat -c '%u:%g' "$CONFIG" 2>/dev/null || true)
    mode=$(stat -c '%a' "$CONFIG" 2>/dev/null || true)
  fi
  restore_tmp=$(mktemp "$PANEL_DIR/.config-restore.XXXXXX" 2>/dev/null || true)
  if [ -n "$restore_tmp" ] && cp -f "$1" "$restore_tmp"; then
    [ -n "$owner" ] && chown "$owner" "$restore_tmp" 2>/dev/null || true
    chmod "${mode:-0600}" "$restore_tmp" 2>/dev/null || chmod 0600 "$restore_tmp"
    mv -f "$restore_tmp" "$CONFIG"
  else
    cp -f "$1" "$CONFIG"
    [ -n "$owner" ] && chown "$owner" "$CONFIG" 2>/dev/null || true
    [ -n "$mode" ] && chmod "$mode" "$CONFIG" 2>/dev/null || true
  fi
}
# دامنه/حالت IP از CLI: کانفیگ اتمیک عوض و مارکر یک‌بارمصرف نوشته
# می‌شود تا باینری در بوت بعدی رکورد دیتابیس را هم همان کند؛ پنل
# ری‌استارت و جواب‌دادنش و مصرف‌شدن مارکر بررسی می‌شود. پیش از
# صدور گواهی پنل ممکن است HTTP یا با گواهی قبلی بالا بیاید، پس
# probe گواهی معیار موفقیت نیست؛ معیار، مصرف مارکر + جواب پنل است.
# شکست واقعی: کانفیگ قبلی + مارکر حالت قبلی برمی‌گردد تا دیتابیس
# هم برگردد و علت روشن گفته می‌شود. موفقیت الکی چاپ نمی‌شود.
set_domain_mode() { # set_domain_mode <domain|ip> [domain]
  acquire_cli_lock
  local mode="$1" domain="${2:-}"
  if [ "$mode" = "domain" ]; then
    domain=$(printf '%s' "$domain" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')
    domain="${domain%.}"
    valid_domain "$domain" || {
      echo "دامنهٔ «$domain» معتبر نیست؛ فقط نام دامنهٔ واقعی بدهید، بدون https:// و بدون پورت، یا برای حالت IP بزنید: rmd ip" >&2
      return 1
    }
  fi
  [ -f "$CONFIG" ] || { echo "پنل نصب‌شده‌ای پیدا نشد ($CONFIG نیست)؛ چیزی تغییر نکرد." >&2; return 1; }
  command -v systemctl >/dev/null 2>&1 || {
    echo "systemctl نیست؛ دامنه/حالت IP بدون ری‌استارت پنل اعمال نمی‌شود و چیزی تغییر نکرد." >&2
    return 1
  }
  local backup
  backup=$(mktemp "${TMPDIR:-/tmp}/rmd-config-backup.XXXXXX") || return 1
  chmod 0600 "$backup"
  cp -f "$CONFIG" "$backup" || { rm -f "$backup"; echo "بکاپ کانفیگ گرفته نشد؛ چیزی تغییر نکرد." >&2; return 1; }
  # Record the REAL previous TLS state (database mirror /
  # served certificate) before touching anything, so a
  # rollback restores it instead of a config guess.
  capture_prev_tls_marker "$backup"
  local port real_mode
  port=$(panel_real_port)
  # rollback مشترک شکست‌های بعد از ری‌استارت: کانفیگ قبلی برمی‌گردد
  # و مارکر حالت واقعی قبلی (ثبت‌شده پیش از تغییر) نوشته می‌شود تا
  # بوت بعدی رکورد دیتابیس را هم به همان حالت برگرداند؛ بعد پنل
  # دوباره ری‌استارت و جواب‌دادنش بررسی می‌شود تا برگشت هم الکی
  # اعلام نشود.
  rollback_domain_mode() { # rollback_domain_mode <علت>
    RMD_TXN_RUNNING=1
    local why="$1" prev_marker="$PREV_TLS_MARKER" prev_source="$PREV_TLS_SOURCE"
    restore_config_backup "$backup"
    if [ -n "$prev_marker" ]; then
      write_tls_mode_marker "$prev_marker" || rm -f "$TLS_MODE_MARKER"
    else
      rm -f "$TLS_MODE_MARKER"
    fi
    rm -f "$backup"
    if systemctl restart rmd-panel 2>/dev/null \
        && wait_panel_answer "$port"; then
      if [ -n "$prev_marker" ] && [ -e "$TLS_MODE_MARKER" ]; then
        echo "$why کانفیگ قبلی برگشت و پنل جواب می‌دهد، ولی مارکر حالت قبلی هنوز مصرف نشده است (باینری قدیمی یا خطای نوشتن دیتابیس)؛ لاگ را ببینید: journalctl -u rmd-panel -n 80 --no-pager" >&2
      elif [ -z "$prev_marker" ]; then
        echo "$why کانفیگ قبلی برگشت و پنل جواب می‌دهد؛ حالت واقعی قبلی از دیتابیس/گواهی قابل‌استخراج نبود، پس برای برگرداندن رکورد دیتابیس مارکری نوشته نشد و ممکن است دیتابیس روی حالت تازه مانده باشد؛ وضعیت را با rmd show-info بررسی و در صورت نیاز صریح تنظیم کنید (rmd domain <دامنه> یا rmd ip)." >&2
      elif [ "$prev_source" = "config" ]; then
        echo "$why کانفیگ قبلی برگشت و پنل جواب می‌دهد؛ حالت قبلی از دیتابیس قابل‌خواندن نبود و از روی کانفیگ قبلی حدس زده شد، پس ممکن است رکورد دیتابیس دقیقاً حالت قبلی نباشد؛ وضعیت را با rmd show-info بررسی کنید." >&2
      else
        echo "$why کانفیگ و حالت واقعی قبلی برگشت و پنل روی آن جواب می‌دهد؛ تغییر انجام نشد." >&2
      fi
    else
      echo "$why کانفیگ قبلی برگشت ولی پنل روی آن هم در مهلت بررسی جواب نداد؛ لاگ را ببینید: journalctl -u rmd-panel -n 80 --no-pager" >&2
    fi
    rmd_txn_disarm
    return 1
  }
  rmd_domain_txn_rollback() {
    rollback_domain_mode "عملیات تغییر دامنه قطع شد؛"
  }
  # From here config/marker mutate: an interrupt must roll
  # back instead of leaving a half-applied domain (round 16).
  rmd_txn_arm rmd_domain_txn_rollback
  if ! python3 - "$CONFIG" "$mode" "$domain" <<'PYEOF'
import json, os, stat, sys, tempfile
path, mode, domain = sys.argv[1], sys.argv[2], sys.argv[3]
try:
    with open(path, encoding="utf-8") as fh:
        cfg = json.load(fh)
except Exception as exc:
    print("کانفیگ پنل خوانده نشد (%s)؛ چیزی تغییر نکرد." % exc, file=sys.stderr)
    raise SystemExit(1)
if not isinstance(cfg, dict):
    print("کانفیگ پنل قالب درستی ندارد؛ چیزی تغییر نکرد.", file=sys.stderr)
    raise SystemExit(1)
tls = cfg.get("tls")
if not isinstance(tls, dict):
    tls = {}
    cfg["tls"] = tls
if mode == "domain":
    tls["domain"] = domain
    tls["ip_mode"] = False
    tls["auto_cert"] = True
else:
    tls["domain"] = ""
    tls["ip_mode"] = True
    # auto_cert در حالت IP هم روشن می‌ماند تا باینری گواهی کوتاه‌عمر
    # خود IP را بگیرد و تمدید کند؛ تا صدور، پنل با HTTP بالا است.
    tls["auto_cert"] = True
st = os.stat(path)
fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path) or ".", prefix=".config-")
try:
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(cfg, fh, ensure_ascii=False, indent=2)
        fh.write("\n")
        fh.flush()
        os.fsync(fh.fileno())
    try:
        os.chown(tmp, st.st_uid, st.st_gid)
    except OSError:
        pass
    os.chmod(tmp, stat.S_IMODE(st.st_mode))
    os.replace(tmp, path)
    dir_fd = os.open(os.path.dirname(path) or ".", os.O_RDONLY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)
except Exception as exc:
    try:
        os.unlink(tmp)
    except OSError:
        pass
    print("نوشتن کانفیگ ناموفق بود (%s)؛ چیزی تغییر نکرد." % exc, file=sys.stderr)
    raise SystemExit(1)
PYEOF
  then
    rmd_txn_disarm
    rm -f "$backup"
    return 1
  fi
  # مارکر باید پیش از ری‌استارت روی دیسک باشد؛ اگر نوشته نشد هنوز
  # چیزی اعمال نشده و کانفیگ قبلی بدون ری‌استارت برمی‌گردد.
  local marker_content
  if [ "$mode" = "domain" ]; then
    marker_content="domain:$domain"
  else
    marker_content="ip"
  fi
  if ! write_tls_mode_marker "$marker_content"; then
    rmd_txn_disarm
    restore_config_backup "$backup"
    rm -f "$backup"
    echo "تغییر اعمال نشد: مارکر حالت TLS در $PANEL_DIR نوشته نشد و کانفیگ قبلی برگشت؛ دسترسی نوشتن آن پوشه را بررسی کنید و دوباره اجرا کنید." >&2
    return 1
  fi
  if ! systemctl restart rmd-panel 2>/dev/null \
      || ! wait_panel_answer "$port"; then
    rollback_domain_mode "پنل با تنظیم تازه در مهلت بررسی جواب نداد؛"
    return 1
  fi
  if [ -e "$TLS_MODE_MARKER" ] || [ -L "$TLS_MODE_MARKER" ]; then
    # پنل جواب می‌دهد ولی مارکر مصرف نشده: باینری آن را نمی‌شناسد
    # (نسخهٔ قدیمی) یا persist در دیتابیس ناموفق بوده است. تغییر
    # اعمال نشده و نباید موفقیت اعلام شود.
    rollback_domain_mode "تغییر اعمال نشد: پنل جواب می‌دهد ولی مارکر حالت TLS مصرف نشد (باینری پنل قدیمی است یا نوشتن دیتابیس ناموفق بود)؛"
    return 1
  fi
  rmd_txn_disarm
  rm -f "$backup"
  # مارکر مصرف شده و پنل جواب می‌دهد: تغییر در دیتابیس ثبت شده است.
  # probe فقط برای دقیق‌گفتن وضعیت گواهی است، نه معیار موفقیت؛ پیش
  # از صدور، پنل ممکن است HTTP یا با گواهی قبلی جواب بدهد.
  real_mode=$(probe_tls_mode "$port" "$domain")
  if [ "$mode" = "domain" ]; then
    case "$real_mode" in
      "domain:$domain"|"domain:*.${domain#*.}")
        echo "دامنهٔ پنل «$domain» شد، در دیتابیس ثبت شد و پنل با گواهی همان دامنه جواب می‌دهد." ;;
      *)
        echo "دامنهٔ پنل «$domain» شد و در دیتابیس ثبت شد؛ صدور گواهی HTTPS خودکار شروع می‌شود و تا صدور ممکن است پنل موقت با HTTP یا گواهی قبلی جواب بدهد." ;;
    esac
    echo "رکورد A دامنه باید به IP همین سرور اشاره کند و پورت ۸۰ باز باشد تا گواهی صادر و تمدید شود؛ آدرس را با rmd show-info بررسی کنید."
  else
    echo "پنل روی حالت IP رفت (بدون دامنه)، در دیتابیس ثبت شد و جواب می‌دهد؛ گواهی IP خودکار گرفته می‌شود (اعتبار حدود ۶ روز، تمدید خودکار؛ پورت 80 باید از اینترنت باز باشد) و تا صدور پنل با HTTP بالا است. آدرس را با rmd show-info و وضعیت گواهی را با rmd status ببینید."
    echo "محدودیت تلگرام: وبهوک فقط پورت‌های 443/80/88/8443 را قبول می‌کند و مینی‌اپ روی https://IP ممکن است رد شود؛ برای آن‌ها دامنه مطمئن‌تر است."
  fi
}
# Verify a downloaded release file against a SHA256SUMS.txt
# fetched ONCE for the whole operation (round 8): re-fetching
# sums from "latest" per file could verify the installer
# against one release and the CLI against the next.
verify_release_file() { # verify_release_file <asset> <path> <sums-file>
  local want got
  [ -f "$3" ] || return 1
  want=$(awk -v name="$1" '{ f=$2; sub(/^\*/, "", f); sub(/^\.\//, "", f); if (f == name) print $1 }' "$3")
  [ "${#want}" -eq 64 ] || return 1
  got=$(sha256sum "$2" 2>/dev/null | awk '{print $1}')
  [ -n "$got" ] && [ "$got" = "$want" ]
}

RMD_BACKUP_FILE=""
RMD_BACKUP_WAS_ACTIVE=0
RMD_BACKUP_DONE=0
rmd_backup_rollback() {
  RMD_TXN_RUNNING=1
  if [ "$RMD_BACKUP_DONE" != "1" ] && [ -n "$RMD_BACKUP_FILE" ]; then
    rm -f "$RMD_BACKUP_FILE"
    echo "آرشیو ناقص بکاپ حذف شد." >&2
  fi
  if [ "$RMD_BACKUP_WAS_ACTIVE" = "1" ]; then
    systemctl start rmd-panel 2>/dev/null || true
    echo "پنل دوباره روشن شد." >&2
  fi
  rmd_txn_disarm
  return 1
}
backup() {
  acquire_cli_lock
  local d="$PANEL_DIR/backups" f part
  local parts=()
  # A backup without the database AND its key is useless; refuse to
  # call a partial copy a backup. Symlinked parts are not followed.
  for part in config.json data.db master.key; do
    if [ -f "$PANEL_DIR/$part" ] && [ ! -L "$PANEL_DIR/$part" ]; then
      parts+=("$part")
    fi
  done
  if [ "${#parts[@]}" -ne 3 ]; then
    echo "بکاپ ساخته نشد: config.json و data.db و master.key هر سه لازم‌اند و در $PANEL_DIR کامل نیستند." >&2
    return 1
  fi
  # Panel certificate pair rides along when present (restore.sh
  # accepts it); a symlinked certs dir is never followed.
  if [ -d "$PANEL_DIR/certs" ] && [ ! -L "$PANEL_DIR/certs" ]; then
    parts+=("certs")
  fi
  # Round 8: WAL/SHM, version and sidecars ride along so the
  # backup restores as one consistent set (restore.sh swaps
  # them atomically and removes stale ones absent here).
  for part in data.db-wal data.db-shm version.json admin-path.txt \
              .update-state.json default-node.desired tls-mode.desired \
              tls-mode.current \
              rmd-panel.prev; do
    if [ -f "$PANEL_DIR/$part" ] && [ ! -L "$PANEL_DIR/$part" ]; then
      parts+=("$part")
    fi
  done
  # Round 10: a symlinked backups/ redirected the whole
  # backup (master.key included) into an attacker-chosen
  # directory, chmod'ed that directory 0700, and the prune
  # below deleted rmd-backup-*.tar.gz names inside it. Refuse
  # a link before mkdir/chmod/mktemp ever follow it, and
  # re-check after mkdir in case it was planted meanwhile.
  if [ -L "$d" ]; then
    echo "بکاپ ساخته نشد: $d symlink است و دنبال نمی‌شود؛ آن را حذف کنید و دوباره اجرا کنید. چیزی تغییر نکرد." >&2
    return 1
  fi
  mkdir -p "$d" || { echo "بکاپ ساخته نشد: پوشهٔ بکاپ ساخته نشد." >&2; return 1; }
  if [ -L "$d" ] || [ ! -d "$d" ]; then
    echo "بکاپ ساخته نشد: $d پوشهٔ واقعی نیست؛ چیزی تغییر نکرد." >&2
    return 1
  fi
  chmod 0700 "$d" 2>/dev/null || true
  # Required space BEFORE stopping the panel: parts size +
  # margin must fit in the backup dir, or nothing changes.
  local need_kb=16384 free_kb part_kb
  for part in "${parts[@]}"; do
    part_kb=$(du -sk "$PANEL_DIR/$part" 2>/dev/null | awk '{print $1}')
    case "$part_kb" in ''|*[!0-9]*) part_kb=0 ;; esac
    need_kb=$((need_kb + part_kb))
  done
  free_kb=$(df -Pk "$d" 2>/dev/null | awk 'NR==2 {print $4}')
  case "$free_kb" in
    ''|*[!0-9]*) : ;;
    *)
      if [ "$free_kb" -lt "$need_kb" ]; then
        echo "بکاپ ساخته نشد: فضای آزاد کافی نیست (حدود ${need_kb}KB لازم، ${free_kb}KB آزاد). پنل متوقف نشد و چیزی تغییر نکرد." >&2
        return 1
      fi ;;
  esac
  # Consistent copy: stop the panel while tar reads the bbolt file
  # (a live copy can tear), then start it again if it was running.
  local was_active=0
  RMD_BACKUP_FILE=""
  RMD_BACKUP_WAS_ACTIVE=0
  RMD_BACKUP_DONE=0
  if systemctl is-active --quiet rmd-panel 2>/dev/null; then
    was_active=1
    RMD_BACKUP_WAS_ACTIVE=1
    # Arm BEFORE stopping the panel (round 16): an interrupt
    # during stop/tar/start restarts the panel and removes
    # the partial archive instead of stranding both.
    rmd_txn_arm rmd_backup_rollback
    if ! systemctl stop rmd-panel 2>/dev/null \
        || systemctl is-active --quiet rmd-panel 2>/dev/null; then
      rmd_txn_disarm
      echo "بکاپ ساخته نشد: پنل متوقف نشد تا کپی یکدست گرفته شود." >&2
      return 1
    fi
  fi
  f=$(mktemp "$d/rmd-backup-$(date +%Y%m%d-%H%M%S)-XXXXXX.tar.gz") || {
    rmd_txn_disarm
    [ "$was_active" = "1" ] && systemctl start rmd-panel 2>/dev/null
    echo "بکاپ ساخته نشد: فایل بکاپ ساخته نشد." >&2
    return 1
  }
  chmod 0600 "$f"
  RMD_BACKUP_FILE="$f"
  # Panel was not active: still arm so an interrupt removes
  # the partial archive instead of leaving a fake backup.
  [ "$was_active" = "1" ] || rmd_txn_arm rmd_backup_rollback
  # Round 18: archive file + parent dir fsync before the backup
  # counts (and before old backups are pruned below); python3
  # when present, else GNU sync on the paths -- a page-cache-only
  # archive can vanish in the power cut it was made for.
  if ! tar -czf "$f" -C "$PANEL_DIR" "${parts[@]}" 2>/dev/null \
      || ! tar -tzf "$f" >/dev/null 2>&1 \
      || ! { { command -v python3 >/dev/null 2>&1 && python3 -c 'import os,sys
for path in sys.argv[1:]:
    fd=os.open(path, os.O_RDONLY)
    try: os.fsync(fd)
    finally: os.close(fd)' "$f" "$d" 2>/dev/null; } \
          || sync "$f" "$d" 2>/dev/null; }; then
    rmd_txn_disarm
    rm -f "$f"
    [ "$was_active" = "1" ] && systemctl start rmd-panel 2>/dev/null
    echo "بکاپ ساخته نشد؛ آرشیو ناقص حذف شد." >&2
    return 1
  fi
  RMD_BACKUP_DONE=1
  if [ "$was_active" = "1" ] && ! systemctl start rmd-panel 2>/dev/null; then
    rmd_txn_disarm
    echo "بکاپ ساخته شد: $f — ولی پنل دوباره بالا نیامد؛ لاگ: journalctl -u rmd-panel -n 80 --no-pager" >&2
    return 1
  fi
  rmd_txn_disarm
  echo "بکاپ ساخته شد: $f"
  echo "SHA-256: $(sha256sum "$f" | awk '{print $1}')"
  # Keep the 5 newest rmd backups; never recurse through symlinks.
  # shellcheck disable=SC2012
  [ -L "$d" ] && return 0
  ls -1dt "$d"/rmd-backup-*.tar.gz 2>/dev/null | grep -vxF "$f" | tail -n +5 \
    | while IFS= read -r old_backup; do
        case "$old_backup" in
          *"/../"*|*"/..") : ;;
          "$d"/rmd-backup-*.tar.gz) rm -f "$old_backup" ;;
        esac
      done || true
}
# Round 29: numeric dotted-version comparison for the update
# downgrade guard. Prints -1/0/1 (a<b, a=b, a>b); unparsable
# input prints nothing so the caller can decide honestly.
version_cmp() { # version_cmp <a> <b>
  local a="${1#v}" b="${2#v}" i x y
  local -a pa pb
  IFS=. read -r -a pa <<< "$a"
  IFS=. read -r -a pb <<< "$b"
  [ "${#pa[@]}" -eq 3 ] && [ "${#pb[@]}" -eq 3 ] || return 0
  for i in 0 1 2; do
    case "${pa[$i]}" in ''|*[!0-9]*) return 0 ;; esac
    case "${pb[$i]}" in ''|*[!0-9]*) return 0 ;; esac
    x=$((10#${pa[$i]})); y=$((10#${pb[$i]}))
    if [ "$x" -lt "$y" ]; then echo -1; return 0; fi
    if [ "$x" -gt "$y" ]; then echo 1; return 0; fi
  done
  echo 0
}
# The installed panel version: the binary's own -version first
# (authoritative), then the version.json beside it.
current_panel_version() {
  local v=""
  if [ -x "$PANEL_DIR/rmd-panel" ]; then
    v=$("$PANEL_DIR/rmd-panel" -version 2>/dev/null \
      | grep -oE 'v[0-9]+\.[0-9]+\.[0-9]+' | head -n 1 || true)
    v="${v#v}"
  fi
  if [ -z "$v" ] && [ -f "$PANEL_DIR/version.json" ]; then
    v=$(sed -n 's/.*"version"[[:space:]]*:[[:space:]]*"v\{0,1\}\([0-9][0-9.]*\)".*/\1/p' \
      "$PANEL_DIR/version.json" | head -n 1)
  fi
  case "$v" in [0-9]*.[0-9]*.[0-9]*) printf '%s' "$v" ;; esac
}
update_all() { # update_all [--allow-downgrade]
  local allow_downgrade=0
  case "${1:-}" in
    "") : ;;
    --allow-downgrade) allow_downgrade=1 ;;
    *)
      echo "گزینهٔ نامعتبر برای update: $1 (فقط --allow-downgrade)" >&2
      return 1 ;;
  esac
  acquire_cli_lock
  local tmp rc=0
  tmp=$(mktemp -d) || return 1
  # Pin the whole operation to ONE release tag (round 8):
  # resolve latest once via panel-version.json, then fetch
  # SHA256SUMS.txt once and both the installer and rmd.sh
  # from that exact tag. The old shape fetched installer,
  # sums (twice) and CLI all from "latest" separately, so a
  # release flip mid-operation paired files from two releases
  # -- and the CLI updated even when the panel update failed.
  local version="" tag="" base=""
  if curl -fsSL --connect-timeout 15 --max-time 120 --max-filesize 1048576 --proto '=https' --proto-redir '=https' \
      "$REL/panel-version.json" -o "$tmp/panel-version.json" 2>/dev/null; then
    version=$(sed -n 's/.*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' \
      "$tmp/panel-version.json" | head -n 1)
  fi
  case "$version" in
    [0-9]*.[0-9]*.[0-9]*) tag="v$version" ;;
    *)
      echo "آپدیت ناموفق بود: نسخهٔ آخرین ریلیز خوانده نشد؛ چیزی تغییر نکرد." >&2
      rm -rf "$tmp"
      return 1 ;;
  esac
  # Round 29: never silently downgrade. "latest" can point
  # below the installed build (a pulled release, a stale
  # mirror); installing it over a newer panel loses fixes and
  # can break the database schema. Only the explicit
  # --allow-downgrade flag may do that.
  local current="" cmp=""
  current=$(current_panel_version)
  if [ -n "$current" ]; then
    cmp=$(version_cmp "$version" "$current")
    if [ "$cmp" = "-1" ] && [ "$allow_downgrade" != "1" ]; then
      echo "آپدیت متوقف شد: نسخهٔ نصب‌شده $current از آخرین ریلیز ($version) جدیدتر است و downgrade خودکار انجام نمی‌شود؛ چیزی تغییر نکرد. اگر واقعاً برگشت به $version را می‌خواهید: rmd update --allow-downgrade" >&2
      rm -rf "$tmp"
      return 1
    fi
    if [ "$cmp" = "0" ]; then
      # Same version: a reinstall is a legitimate repair path.
      echo "پنل روی همین نسخه است ($current)؛ نصب مجدد همان ریلیز برای تعمیر ادامه پیدا می‌کند."
    fi
    if [ "$cmp" = "-1" ]; then
      echo "هشدار: با --allow-downgrade از $current به $version برمی‌گردید." >&2
    fi
  else
    echo "نسخهٔ فعلی پنل خوانده نشد؛ مقایسهٔ downgrade ممکن نیست و آپدیت به $version ادامه پیدا می‌کند." >&2
  fi
  base="https://github.com/RMDxRambod/RMD-Panel/releases/download/$tag"
  if ! curl -fsSL --connect-timeout 15 --max-time 120 --max-filesize 1048576 --proto '=https' --proto-redir '=https' \
      "$base/SHA256SUMS.txt" -o "$tmp/SHA256SUMS.txt" 2>/dev/null; then
    echo "آپدیت ناموفق بود: SHA256SUMS.txt ریلیز $tag دانلود نشد؛ چیزی تغییر نکرد." >&2
    rm -rf "$tmp"
    return 1
  fi
  # Installer is executed as root: verify it against the pinned
  # release SHA256SUMS.txt first, exactly like the binary.
  if curl -fsSL --connect-timeout 15 --max-time 300 --max-filesize 1048576 --proto '=https' --proto-redir '=https' "$base/install-rmd-panel.sh" -o "$tmp/p.sh" \
      && verify_release_file install-rmd-panel.sh "$tmp/p.sh" "$tmp/SHA256SUMS.txt" \
      && bash -n "$tmp/p.sh" && RMD_PANEL_LOCK_HELD=1 bash "$tmp/p.sh"; then
    :
  else
    echo "آپدیت پنل ناموفق بود (دانلود یا checksum یا نصب)؛ دستور rmd هم دست نخورد تا با پنل هم‌نسخه بماند." >&2
    rm -rf "$tmp"
    return 1
  fi
  # نصب اتمیک CLI از همان تگ pin‌شده: دانلود و بررسی checksum در
  # فایل موقت همان پوشه، بعد rename؛ دانلود ناقص هرگز دستور rmd
  # فعلی را خراب نمی‌کند.
  local cli_tmp=""
  cli_tmp=$(mktemp "$BIN_DIR/.rmd.XXXXXX" 2>/dev/null || true)
  if [ -n "$cli_tmp" ] \
      && curl -fsSL --connect-timeout 15 --max-time 120 --max-filesize 1048576 --proto '=https' --proto-redir '=https' "$base/rmd.sh" -o "$cli_tmp" \
      && [ -s "$cli_tmp" ] && bash -n "$cli_tmp" \
      && verify_release_file rmd.sh "$cli_tmp" "$tmp/SHA256SUMS.txt"; then
    chmod 0755 "$cli_tmp"
    if mv -f "$cli_tmp" "$BIN_DIR/rmd"; then
      echo "دستور rmd به‌روز شد."
    else
      rm -f "$cli_tmp"
      echo "آپدیت دستور rmd ناموفق بود؛ نسخه فعلی دست نخورد." >&2
      rc=1
    fi
  else
    [ -n "$cli_tmp" ] && rm -f "$cli_tmp"
    echo "آپدیت دستور rmd ناموفق بود؛ نسخه فعلی دست نخورد." >&2
    rc=1
  fi
  rm -rf "$tmp"
  return "$rc"
}
uninstall() {
  acquire_cli_lock
  if ! read -r -p "برای حذف کامل پنل و نودها DELETE را تایپ کنید: " a; then echo "لغو شد."; return; fi
  [ "$a" = "DELETE" ] || { echo "لغو شد."; return; }
  if ! backup; then
    echo "حذف متوقف شد چون بکاپ ساخته نشد." >&2
    return 1
  fi
  # Round 10: enumerate node units from unit FILES, not only
  # loaded units. list-units misses inactive/disabled units, so
  # their files and *.wants enable-symlinks dangled after
  # uninstall (and a wants link to a deleted unit breaks boot
  # transactions). Root helper scripts in /etc/rmd-node-* were
  # left armed the same way.
  local u f units=""
  for f in "$SYSTEMD_DIR"/rmd-node*.service "$SYSTEMD_DIR"/rmd-node*.path \
           "$SYSTEMD_DIR"/rmd-panel.service \
           "$SYSTEMD_DIR"/rmd-panel-update.service \
           "$SYSTEMD_DIR"/rmd-panel-update.path; do
    [ -e "$f" ] || [ -L "$f" ] || continue
    u=$(basename "$f")
    case "$u" in
      rmd-node*.service|rmd-node*.path|rmd-panel.service|\
      rmd-panel-update.service|rmd-panel-update.path)
        case " $units " in *" $u "*) : ;; *) units="$units $u" ;; esac ;;
    esac
  done
  for u in $(systemctl list-unit-files 'rmd-node*' 'rmd-panel*' \
               --no-legend 2>/dev/null | awk '{print $1}'); do
    case "$u" in
      rmd-node*.service|rmd-node*.path|rmd-panel.service|\
      rmd-panel-update.service|rmd-panel-update.path)
        case " $units " in *" $u "*) : ;; *) units="$units $u" ;; esac ;;
    esac
  done
  # The transient rollback unit (systemd-run, no unit file)
  # races uninstall (round 15): it can swap the panel binary
  # and restart the service while files are being deleted.
  # Stop it first and prove it inactive before anything goes.
  systemctl stop rmd-panel-rollback.service 2>/dev/null || true
  if systemctl is-active --quiet rmd-panel-rollback.service 2>/dev/null; then
    echo "حذف متوقف شد: سرویس برگشت خودکار (rmd-panel-rollback) متوقف نشد؛ چیزی حذف نشد. وضعیت: systemctl status rmd-panel-rollback" >&2
    return 1
  fi
  systemctl reset-failed rmd-panel-rollback.service 2>/dev/null || true
  # Stop watchers/updaters first, then node services, then the
  # panel; prove every service stopped before deleting any unit
  # file (a running process must not hold ports with its unit
  # gone).
  for u in $units; do
    case "$u" in *.path|*-update.service)
      systemctl stop "$u" 2>/dev/null || true ;;
    esac
  done
  for u in $units; do
    case "$u" in *.path|*-update.service) : ;;
      *) systemctl stop "$u" 2>/dev/null || true ;;
    esac
  done
  systemctl stop rmd-panel 2>/dev/null || true
  for u in $units rmd-panel.service; do
    if systemctl is-active --quiet "$u" 2>/dev/null; then
      echo "حذف متوقف شد: سرویس $u متوقف نشد؛ یونیت‌ها حذف نشدند. وضعیت: systemctl status $u" >&2
      return 1
    fi
  done
  for u in $units; do
    systemctl disable "$u" 2>/dev/null || true
  done
  systemctl disable rmd-panel 2>/dev/null || true
  for u in $units; do
    rm -f "$SYSTEMD_DIR/$u"
    # Enable symlinks disable may have missed (unit file was
    # already gone, or wants dir is nonstandard).
    for f in "$SYSTEMD_DIR"/*.wants/"$u"; do
      [ -L "$f" ] && rm -f "$f"
    done
  done
  rm -f "$SYSTEMD_DIR/rmd-panel.service" \
    "$ETC_DIR/rmd-panel/apply-update.sh" \
    "$ETC_DIR/rmd-panel/rmd-panel.prev.pin" \
    "$ETC_DIR/rmd-panel/.update-request.processing" \
    "$ETC_DIR/rmd-panel/.update-request.failed" \
    "$ETC_DIR/rmd-panel/.update-request.queued" \
    "$PANEL_DIR/.update-request.json" \
    "$PANEL_DIR/.update-operation.json"
  # Spilled queued requests (round 15): left behind, a later
  # reinstall's helper would promote and replay them against
  # the fresh install.
  for f in "$ETC_DIR"/rmd-panel/.update-request.queued.*; do
    [ -e "$f" ] || [ -L "$f" ] || continue
    rm -f "$f"
  done
  # Node root helpers: the staged-update applier and its pinned
  # binary copy must not outlive the units that ran them.
  for f in "$ETC_DIR"/rmd-node-*; do
    [ -d "$f" ] && [ ! -L "$f" ] || continue
    case "$(basename "$f")" in
      rmd-node-*[!A-Za-z0-9_.-]*) continue ;;
    esac
    rm -f "$f/apply-staged-update.sh" "$f/.apply-bin" \
          "$f/binary.sha256"
  done
  # Resolver: removing the drop-in alone left /etc/resolv.conf
  # pointing at the installer's public nameservers forever
  # (round 10). Restore exactly what the installer recorded in
  # .resolv-backup (symlink/file/absent), then restart resolved
  # so its stub listener comes back.
  # Root-owned marker only (round 11): the legacy marker in
  # the service-writable panel dir could be forged by the
  # daemon to make uninstall restore an attacker resolv.conf.
  local marker="$ETC_DIR/rmd-panel/.resolv-backup" kind="" target=""
  if [ "$ETC_DIR" = "/etc" ] && [ -f "$marker" ] \
      && [ "$(stat -c %u "$marker" 2>/dev/null || echo -1)" != "0" ]; then
    echo "هشدار: نشان resolver مالک root نیست و استفاده نشد؛ resolv.conf دست نخورد." >&2
    marker=""
  fi
  if [ -f "$RESOLVED_DROPIN" ] || { [ -n "$marker" ] && [ -f "$marker" ]; }; then
    if [ -n "$marker" ] && [ -f "$marker" ] && [ ! -L "$marker" ]; then
      kind=$(head -n 1 "$marker" 2>/dev/null || true)
      case "$kind" in
        symlink)
          target=$(sed -n '2p' "$marker" 2>/dev/null || true)
          case "$target" in
            /*)
              case "$target" in
                *[[:space:]]*) target="" ;;
              esac ;;
            *) target="" ;;
          esac
          if [ -n "$target" ]; then
            rm -f "$RESOLV_CONF"
            ln -s "$target" "$RESOLV_CONF"
            echo "/etc/resolv.conf به symlink قبلی برگشت: $target"
          else
            echo "هشدار: مقصد قبلی resolv.conf خوانا نیست؛ فایل فعلی دست نخورد." >&2
          fi ;;
        file)
          local resolv_tmp
          resolv_tmp=$(mktemp "$(dirname "$RESOLV_CONF")/.resolv.XXXXXX" 2>/dev/null || true)
          if [ -n "$resolv_tmp" ] && tail -n +2 "$marker" > "$resolv_tmp"; then
            chmod 0644 "$resolv_tmp"
            mv -f "$resolv_tmp" "$RESOLV_CONF"
            echo "/etc/resolv.conf از بکاپ نصاب برگشت."
          else
            [ -n "$resolv_tmp" ] && rm -f "$resolv_tmp"
            echo "هشدار: برگرداندن resolv.conf ناموفق بود؛ فایل فعلی دست نخورد." >&2
          fi ;;
        absent)
          rm -f "$RESOLV_CONF"
          echo "/etc/resolv.conf حذف شد (پیش از نصب نبود)." ;;
        *)
          echo "هشدار: نشان resolver خوانا نیست؛ resolv.conf دست نخورد." >&2 ;;
      esac
    else
      echo "هشدار: بکاپ resolver پیدا نشد؛ resolv.conf دست نخورد. اگر DNS کار نکرد: systemctl restart systemd-resolved" >&2
    fi
    rm -f "$RESOLVED_DROPIN"
    [ -n "$marker" ] && rm -f "$marker"
    if systemctl is-active --quiet systemd-resolved 2>/dev/null; then
      systemctl restart systemd-resolved 2>/dev/null || true
    fi
  fi
  systemctl daemon-reload 2>/dev/null || true
  systemctl reset-failed rmd-panel 2>/dev/null || true
  echo "سرویس‌ها حذف شدند؛ داده در $PANEL_DIR ماند تا خودتان پاک کنید."
  echo "بکاپ داخل $PANEL_DIR/backups است؛ قبل از پاک‌کردن داده آن را جای امن کپی کنید."
}
logs() { journalctl -u rmd-panel -n 80 --no-pager 2>/dev/null || echo "لاگی نیست"; }

case "${1:-menu}" in
  status) status_all ;;
  start) svc start rmd-panel ;;
  stop) svc stop rmd-panel ;;
  restart) svc restart rmd-panel ;;
  logs|log) logs ;;
  info|show-info) show_info ;;
  update) shift; update_all "$@" ;;
  backup) backup ;;
  reset-password) if read -r -s -p "رمز تازه: " p; then echo; reset_password "$p"; else echo "لغو شد." >&2; exit 1; fi ;;
  port) set_port "${2:?پورت را بدهید}" ;;
  domain) set_domain_mode domain "${2:?دامنه را بدهید}" ;;
  ip) set_domain_mode ip ;;
  uninstall) uninstall ;;
  help|-h|--help) echo "rmd [status|start|stop|restart|logs|info|update [--allow-downgrade]|backup|reset-password|port N|domain D|ip|uninstall]" ;;
  menu)
    while true; do
      echo; echo "=== مدیریت RMD PANEL ==="; status_all
      echo "1) وضعیت  2) شروع  3) توقف  4) ری‌استارت  5) لاگ"
      echo "6) اطلاعات ورود  7) آپدیت  8) بکاپ  9) بازنشانی رمز"
      echo "10) تغییر پورت  11) دامنه  12) حالت IP  13) حذف امن  0) خروج"
      # EOF (closed stdin / Ctrl-D) leaves the menu instead of
      # spinning on "invalid choice" forever.
      if ! read -r -p "انتخاب: " n; then echo; exit 0; fi
      case "$n" in
        1) status_all;; 2) svc start rmd-panel;; 3) svc stop rmd-panel;;
        4) svc restart rmd-panel;; 5) logs;; 6) show_info;; 7) update_all;;
        8) backup;; 9) if read -r -s -p "رمز تازه: " p; then echo; reset_password "$p"; else echo; fi;;
        10) if read -r -p "پورت تازه: " p; then set_port "$p"; fi;;
        11) if read -r -p "دامنه واقعی: " p; then set_domain_mode domain "$p"; fi;;
        12) set_domain_mode ip;; 13) uninstall;; 0) exit 0;;
        *) echo "انتخاب نامعتبر";;
      esac
    done ;;
  *) echo "دستور نامعتبر؛ rmd help" >&2; exit 1 ;;
esac
