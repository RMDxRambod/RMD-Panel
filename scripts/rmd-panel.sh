#!/usr/bin/env bash
# RMD PANEL — اجرای پنل از ترمینال هاست/سرور
# استفاده:
#   ./rmd-panel.sh start|stop|restart|status|logs|run
# روی هاست cPanel: restart علاوه بر پروسهٔ ترمینال، Passenger را هم
# با tmp/restart.txt ری‌استارت می‌کند تا نسخهٔ تازه روی دامنه بالا بیاید.
# این اسکریپت فقط پروسهٔ خودش (pidfile خودش) را مدیریت می‌کند و به
# پروژه‌ها و ربات‌های دیگر دست نمی‌زند.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PANEL_DIR="${RMD_PANEL_DIR:-}"
if [ -z "$PANEL_DIR" ]; then
  for cand in "$SCRIPT_DIR/../panel-host" "$SCRIPT_DIR" "$HOME/panel-host" "./panel-host" "."; do
    if [ -f "$cand/app.py" ] && [ -f "$cand/passenger_wsgi.py" ]; then
      PANEL_DIR="$(cd "$cand" && pwd)"; break
    fi
  done
fi
if [ -z "${PANEL_DIR:-}" ] || [ ! -f "$PANEL_DIR/app.py" ]; then
  echo "پوشهٔ پنل پیدا نشد. RMD_PANEL_DIR را به پوشهٔ panel-host بدهید." >&2
  exit 1
fi

RUN_DIR="$PANEL_DIR/.run"
PID_FILE="$RUN_DIR/panel.pid"
LOG_FILE="$RUN_DIR/panel.log"
PORT="${PORT:-8000}"

find_python() {
  if [ -n "${RMD_PYTHON:-}" ] && [ -x "${RMD_PYTHON}" ]; then echo "$RMD_PYTHON"; return; fi
  # virtualenv هاست cPanel (Setup Python App)
  local v
  for v in "$HOME"/virtualenv/panel-host/*/bin/python "$HOME"/virtualenv/*/bin/python; do
    [ -x "$v" ] && { echo "$v"; return; }
  done
  command -v python3 || command -v python
}

case "$PORT" in
  ''|*[!0-9]*) echo "PORT معتبر نیست." >&2; exit 2 ;;
esac
[ "$PORT" -ge 1 ] && [ "$PORT" -le 65535 ] || { echo "PORT معتبر نیست." >&2; exit 2; }

pid_alive() {
  [ -f "$PID_FILE" ] && [ ! -L "$PID_FILE" ] || return 1
  local pid; pid="$(cat "$PID_FILE" 2>/dev/null || true)"
  case "$pid" in ''|*[!0-9]*|0|1) return 1 ;; esac
  kill -0 "$pid" 2>/dev/null || return 1
  # فقط پروسهٔ خودمان: خط فرمان باید app.py همین پنل باشد و cwd
  # پروسه همان پوشهٔ پنل باشد تا pid بازیافتی پروسهٔ دیگری کشته نشود.
  if [ -r "/proc/$pid/cmdline" ]; then
    tr '\0' ' ' < "/proc/$pid/cmdline" | grep -q "app.py" || return 1
    local cwd; cwd="$(readlink "/proc/$pid/cwd" 2>/dev/null || true)"
    [ -z "$cwd" ] || [ "$cwd" = "$PANEL_DIR" ] || return 1
  fi
  echo "$pid"
}

cmd_start() {
  if pid_alive >/dev/null; then echo "پنل از قبل در حال اجراست (pid $(pid_alive))"; return 0; fi
  mkdir -p "$RUN_DIR"
  local py; py="$(find_python)"
  [ -n "$py" ] || { echo "پایتون پیدا نشد." >&2; return 1; }
  cd "$PANEL_DIR"
  PORT="$PORT" nohup "$py" app.py >>"$LOG_FILE" 2>&1 &
  echo $! > "$PID_FILE"
  sleep 2
  if pid_alive >/dev/null; then
    echo "پنل بالا آمد: http://127.0.0.1:$PORT (pid $(pid_alive))"
    echo "لاگ: $LOG_FILE"
  else
    echo "پنل بالا نیامد؛ آخر لاگ:" >&2; tail -20 "$LOG_FILE" >&2; return 1
  fi
}

cmd_stop() {
  local pid; pid="$(pid_alive || true)"
  if [ -z "$pid" ]; then echo "پنل ترمینال در حال اجرا نیست."; rm -f "$PID_FILE"; return 0; fi
  kill "$pid" 2>/dev/null || true
  for _ in 1 2 3 4 5; do kill -0 "$pid" 2>/dev/null || break; sleep 1; done
  if kill -0 "$pid" 2>/dev/null; then
    # Re-verify identity before SIGKILL (pid could have been reused).
    if [ "$(pid_alive || true)" = "$pid" ]; then
      kill -9 "$pid" 2>/dev/null || true
    fi
  fi
  if kill -0 "$pid" 2>/dev/null && [ "$(pid_alive || true)" = "$pid" ]; then
    echo "پنل متوقف نشد (pid $pid)." >&2
    return 1
  fi
  rm -f "$PID_FILE"
  echo "پنل متوقف شد."
}

cmd_restart() {
  cmd_stop
  # ری‌استارت Passenger روی cPanel تا دامنه نسخهٔ تازه را سرو کند
  if [ -f "$PANEL_DIR/passenger_wsgi.py" ]; then
    mkdir -p "$PANEL_DIR/tmp" && touch "$PANEL_DIR/tmp/restart.txt"
    echo "Passenger هم ری‌استارت شد (tmp/restart.txt)."
  fi
  cmd_start
}

cmd_status() {
  local pid; pid="$(pid_alive || true)"
  if [ -n "$pid" ]; then
    echo "وضعیت: در حال اجرا (pid $pid) روی پورت $PORT"
  else
    echo "وضعیت: پروسهٔ ترمینال خاموش است (روی cPanel ممکن است Passenger روی دامنه سرو کند)."
  fi
  echo "پوشهٔ پنل: $PANEL_DIR"
  [ -f "$LOG_FILE" ] && echo "لاگ: $LOG_FILE"
}

cmd_logs() { mkdir -p "$RUN_DIR"; touch "$LOG_FILE"; tail -n "${2:-80}" -f "$LOG_FILE"; }
cmd_run() {
  local py; py="$(find_python)"; cd "$PANEL_DIR"
  echo "اجرای مستقیم روی http://127.0.0.1:$PORT — توقف با Ctrl+C"
  PORT="$PORT" exec "$py" app.py
}

case "${1:-status}" in
  start) cmd_start ;;
  stop) cmd_stop ;;
  restart) cmd_restart ;;
  status) cmd_status ;;
  logs) cmd_logs "$@" ;;
  run) cmd_run ;;
  *) echo "استفاده: $0 start|stop|restart|status|logs|run" >&2; exit 2 ;;
esac
