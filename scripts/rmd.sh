#!/usr/bin/env bash
# RMD PANEL management CLI — run `rmd` for the Persian menu.
set -u
PANEL_DIR="${RMD_PANEL_DIR:-/opt/rmd-panel}"
CONFIG="$PANEL_DIR/config.json"
REL="https://github.com/RMDxRambod/RMD-Panel/releases/latest/download"
CTRL_SOCK="${RMD_CTRL_SOCK:-/run/whiteprivatedns/control.sock}"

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
reset_password() {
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
set_port() {
  case "$1" in ''|*[!0-9]*) echo "پورت نامعتبر است." >&2; return 1;; esac
  [ "$1" -ge 1 ] && [ "$1" -le 65535 ] || { echo "پورت نامعتبر است." >&2; return 1; }
  printf '{"port":%s}' "$1" | control_call PUT /v1/settings/panel-port || return 1
  systemctl restart rmd-panel 2>/dev/null || true
  echo "پورت پنل $1 شد و پنل ری‌استارت شد."
}

svc() { systemctl "$1" "$2" 2>/dev/null || echo "سرویس $2 پیدا نشد یا خطا داد"; }
status_all() {
  echo "== وضعیت RMD =="
  systemctl is-active rmd-panel 2>/dev/null | sed 's/^/پنل: /' || echo "پنل: نصب نیست"
  for u in $(systemctl list-units 'rmd-node*' --no-legend 2>/dev/null | awk '{print $1}'); do
    echo "$u: $(systemctl is-active "$u" 2>/dev/null)"
  done
}
show_info() {
  if [ -f "$PANEL_DIR/install-rmd-panel.sh" ]; then bash "$PANEL_DIR/install-rmd-panel.sh" --show-info; return; fi
  python3 - "$CONFIG" <<'PY'
import json,sys
try: c=json.load(open(sys.argv[1]))
except Exception: print("پنل نصب نیست یا کانفیگ خوانده نشد"); raise SystemExit
s=c.get("server",{}); t=c.get("tls",{})
host=t.get("domain") or s.get("public_ip") or "<IP-سرور>"
scheme="https" if t.get("domain") else "http"
print(f"آدرس پنل: {scheme}://{host}:{s.get('web_port','')}")
print(f"نام کاربری: {s.get('admin_username','admin')}")
print(f"رمز ثبت‌شده در کانفیگ: {s.get('admin_password','')}")
PY
}
edit_config() { # key value
  case "$1" in
    port) case "$2" in ''|*[!0-9]*) echo "پورت نامعتبر است." >&2; return 1;; esac; [ "$2" -ge 1 ] && [ "$2" -le 65535 ] || { echo "پورت نامعتبر است." >&2; return 1; } ;;
    password) [ -n "$2" ] || { echo "رمز نمی‌تواند خالی باشد." >&2; return 1; } ;;
    domain) case "$2" in ''|*/*|*' '*|*example.com*) echo "دامنه نامعتبر است." >&2; return 1;; esac ;;
  esac
  python3 - "$CONFIG" "$1" "$2" <<'PY'
import json,sys
p,k,v=sys.argv[1],sys.argv[2],sys.argv[3]
c=json.load(open(p))
if k=="port": c.setdefault("server",{})["web_port"]=int(v)
elif k=="domain":
    c.setdefault("tls",{})["domain"]=v; c["tls"]["ip_mode"]=False; c["tls"]["auto_cert"]=True
elif k=="ip":
    c.setdefault("tls",{})["domain"]=""; c["tls"]["ip_mode"]=True; c["tls"]["auto_cert"]=False
elif k=="password": c.setdefault("server",{})["admin_password"]=v
json.dump(c,open(p,"w"),ensure_ascii=False,indent=2)
PY
  [ $? -eq 0 ] || { echo "تغییر کانفیگ ناموفق بود." >&2; return 1; }
  systemctl restart rmd-panel 2>/dev/null || true
  echo "انجام شد و پنل ری‌استارت شد."
}
backup() {
  d="$PANEL_DIR/backups"; mkdir -p "$d"; f="$d/rmd-backup-$(date +%Y%m%d-%H%M%S).tar.gz"
  tar -czf "$f" -C "$PANEL_DIR" config.json data.db master.key 2>/dev/null || tar -czf "$f" -C "$(dirname "$PANEL_DIR")" "$(basename "$PANEL_DIR")"
  echo "بکاپ ساخته شد: $f"
}
update_all() {
  tmp=$(mktemp -d)
  curl -fsSL "$REL/install-rmd-panel.sh" -o "$tmp/p.sh" && bash "$tmp/p.sh" || echo "آپدیت پنل ناموفق بود"
  if curl -fsSL "$REL/rmd.sh" -o "$tmp/rmd.new" && bash -n "$tmp/rmd.new"; then
    chmod +x "$tmp/rmd.new"
    cp "$tmp/rmd.new" /usr/local/bin/.rmd.tmp && mv -f /usr/local/bin/.rmd.tmp /usr/local/bin/rmd
  else
    echo "آپدیت دستور rmd ناموفق بود؛ نسخه فعلی دست نخورد."
  fi
  rm -rf "$tmp"
}
uninstall() {
  read -r -p "برای حذف کامل پنل و نودها DELETE را تایپ کنید: " a
  [ "$a" = "DELETE" ] || { echo "لغو شد."; return; }
  backup || true
  systemctl stop rmd-panel 'rmd-node*' 2>/dev/null || true
  systemctl disable rmd-panel 'rmd-node*' 2>/dev/null || true
  rm -f /etc/systemd/system/rmd-panel.service /etc/systemd/system/rmd-node*.service
  systemctl daemon-reload 2>/dev/null || true
  echo "سرویس‌ها حذف شدند؛ داده در $PANEL_DIR ماند تا خودتان پاک کنید."
}
logs() { journalctl -u rmd-panel -n 80 --no-pager 2>/dev/null || echo "لاگی نیست"; }

case "${1:-menu}" in
  status) status_all ;;
  start) svc start rmd-panel ;;
  stop) svc stop rmd-panel ;;
  restart) svc restart rmd-panel ;;
  logs|log) logs ;;
  info|show-info) show_info ;;
  update) update_all ;;
  backup) backup ;;
  reset-password) read -r -s -p "رمز تازه: " p; echo; reset_password "$p" ;;
  port) set_port "${2:?پورت را بدهید}" ;;
  domain) edit_config domain "${2:?دامنه را بدهید}" ;;
  ip) edit_config ip "" ;;
  uninstall) uninstall ;;
  help|-h|--help) echo "rmd [status|start|stop|restart|logs|info|update|backup|reset-password|port N|domain D|ip|uninstall]" ;;
  menu)
    while true; do
      echo; echo "=== مدیریت RMD PANEL ==="; status_all
      echo "1) وضعیت  2) شروع  3) توقف  4) ری‌استارت  5) لاگ"
      echo "6) اطلاعات ورود  7) آپدیت  8) بکاپ  9) بازنشانی رمز"
      echo "10) تغییر پورت  11) دامنه  12) حالت IP  13) حذف امن  0) خروج"
      read -r -p "انتخاب: " n
      case "$n" in
        1) status_all;; 2) svc start rmd-panel;; 3) svc stop rmd-panel;;
        4) svc restart rmd-panel;; 5) logs;; 6) show_info;; 7) update_all;;
        8) backup;; 9) read -r -s -p "رمز تازه: " p; echo; reset_password "$p";;
        10) read -r -p "پورت تازه: " p; set_port "$p";;
        11) read -r -p "دامنه واقعی: " p; edit_config domain "$p";;
        12) edit_config ip "";; 13) uninstall;; 0) exit 0;;
        *) echo "انتخاب نامعتبر";;
      esac
    done ;;
  *) echo "دستور نامعتبر؛ rmd help" >&2; exit 1 ;;
esac
