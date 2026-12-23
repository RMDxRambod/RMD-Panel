#!/usr/bin/env bash
# ==============================================================================
# RMD NODE — نصب ایزولهٔ نود روی سروری که سرویس‌های دیگری هم دارد
#
# اتصال نود فقط با یک کد یک‌بارمصرف کوتاه‌عمر است: نصاب فقط
# همان کد را در این اسکریپت وارد می‌کند (پرسش مخفی، متغیر محیطی
# RMD_NODE_JOIN_CODE یا فایل --join-code-file). سرتیفیکیت یا IP به‌صورت دستی
# وارد نمی‌شود: IP از مسیر پیش‌فرض/آدرس‌های همین سرور تشخیص داده می‌شود،
# دامنه اختیاری است و در صورت معتبر بودن از hostname تشخیص داده می‌شود و
# کلید/سرتیفیکیت خود نود داخل پوشهٔ همان نمونه ساخته می‌شود.
#
# بعد از نصب، نود به‌صورت outbound وصل می‌شود و منتظر تأیید مدیر در پنل
# می‌ماند. تا تأیید مدیر، سرویس کاربر نهایی فعال نیست و listenerهای
# 53/80/443 برای کاربر نهایی باز نمی‌شوند؛ بعد از تأیید، همان IP دقیق با
# DNS روی 53 (UDP/TCP)، HTTP روی 80 و HTTPS/SNI روی 443 سرویس می‌دهد.
# پورت رندوم هرگز جای DNS استاندارد نمی‌نشیند.
#
# دو حالت نصب:
#   ۱) standalone (dedicated): نود مستقل روی یک IP جدا.
#   ۲) gateway: یک gateway مشترک روی یک IP و چند نود منطقی زیر آن؛ نود
#      منطقی پروسه/bind/پورت جدا و کد جدا ندارد و در پنل زیر همان gateway
#      تأیید می‌شود.
#
# این نصب‌کننده برای سرور مشترک طراحی شده است: پنل‌های دیگر، Sanaei/3x-ui،
# Marzban، Docker، nginx و نودهای دیگر روی همان سرور می‌مانند و این اسکریپت
# به هیچ‌کدام دست نمی‌زند؛ هیچ سرویس دیگری stop/restart/kill نمی‌شود،
# فایروال flush/تغییر نمی‌کند، Docker prune و تغییر سراسری کرنل ندارد و کانفیگ
# یا فایل دیگران تغییر/حذف نمی‌شود. preflight و dry-run فقط‌خواندنی‌اند و
# تعارض پورت قبل از هر تغییری و قبل از مصرف کد، نصب را متوقف می‌کند.
#
# هر نمونه کاملاً جداست: کاربر سیستمی rmd-node-<name>، پوشهٔ
# /opt/rmd-node-<name>، کانفیگ/داده/لاگ/کلید جدا، سرویس
# rmd-node-<name>.service، bind فقط روی IP تشخیص‌داده‌شده/مشخص‌شده و سقف
# منابع systemd. update/uninstall/status/logs فقط همان نمونه را لمس می‌کند،
# نصب دوباره idempotent است و rollback فقط فایل‌های خودش را برمی‌گرداند.
# هیچ آدرس سرور مرکزی و هیچ credential/کد خامی چاپ نمی‌شود.
#
# فایروال دست نمی‌خورد؛ بازکردن 53/80/443 روی همان IP با خودتان است.
# راهنمای کامل: docs/RMD-NODE-INSTALLER-FA.md
# ==============================================================================

set -Eeuo pipefail
umask 077

# ------------------------------------------------------------------------------
# تنظیمات انتشار (ثابت؛ هیچ آرگومان یا متغیر محیطی منبع دانلود یا checksum
# را عوض نمی‌کند). {arch} با amd64 یا arm64 جایگزین می‌شود. این مقادیر باید
# هم‌زمان با نصب‌کنندهٔ پنل به‌روز شوند.
# ------------------------------------------------------------------------------
RELEASE_URL="https://github.com/RMDxRambod/RMD-Panel/releases/latest/download/rmd-panel-linux-{arch}"
RELEASE_SHA256_AMD64="36fd551c0350d582a4a182d6bf13e54bc31d81821ddf2757bc8bec6129937533"
RELEASE_SHA256_ARM64="46cd529d48d19482b622208d0dca3b51180c095ac06272bdb2acf99dccd6ed75"
INSTALLER_VERSION="1.1.0"

# ریشهٔ فایل‌سیستم: در حالت عادی خالی است. فقط برای تست با fake root مقدار
# می‌گیرد تا همهٔ مسیرها زیر یک پوشهٔ موقت بروند و هیچ مسیر واقعی لمس نشود.
ROOT="${RMD_NODE_ROOT:-}"
case "${ROOT}" in
    ""|/) ROOT="" ;;
    */) ROOT="${ROOT%/}" ;;
esac
FAKE_ROOT=0
[ -n "${ROOT}" ] && FAKE_ROOT=1

# پورت‌های استاندارد کاربر نهایی (اجباری) و پورت‌های اضافهٔ باینری.
CORE_PORTS="53 80 443"
EXTRA_PORTS="853 8443 5222 5223 2099 8393"

# ورودی‌ها
COMMAND=""
NAME=""
GATEWAY=""
MODE="standalone"
MODE_GIVEN=0
BIND_IP=""
PUBLIC_IP=""
DOMAIN=""
DOMAIN_GIVEN=0
NO_DOMAIN=0
WEB_PORT=""
MEMORY_MAX="768M"
MEMORY_GIVEN=0
CPU_QUOTA="100%"
CPU_GIVEN=0
DISABLE_EXTRA=0
DISABLE_EXTRA_GIVEN=0
PURGE=0
KEEP_DATA=0
ASSUME_YES=0
LOG_LINES="80"
DRY_RUN=0
JOIN_CODE_FILE=""
# نام کاربرپسند اصلی RMD_NODE_JOIN_CODE است؛ RMD_NODE_JOIN_TOKEN فقط برای
# سازگاری با نسخهٔ قبلی نصاب پذیرفته می‌شود.
JOIN_CODE="${RMD_NODE_JOIN_CODE:-${RMD_NODE_JOIN_TOKEN:-}}"
# آدرس پنل از --panel-url، RMD_PANEL_URL یا پرسش تعاملی؛ باینری اوپن‌سورس
# هیچ آدرس پنلی داخل خودش ندارد.
PANEL_URL="${RMD_PANEL_URL:-}"
JOIN_WAIT_SECONDS="${RMD_NODE_JOIN_WAIT_SECONDS:-10}"
case "${JOIN_WAIT_SECONDS}" in *[!0-9]*|"") JOIN_WAIT_SECONDS=10 ;; esac
[ "${JOIN_WAIT_SECONDS}" -gt 60 ] && JOIN_WAIT_SECONDS=60

# وضعیت داخلی
ARCH=""
RELEASE_SHA256=""
LISTENERS_FILE=""
CONFLICTS=0
CONFLICT_REPORT=""
EXISTING=0
CREATED_USER=0
TMP_BIN=""
IP_SOURCE=""
DOMAIN_SOURCE=""
INSTANCE_ID=""
CERT_READY=0
JOIN_STATE="not-joined"
HEALTH_STABLE="${RMD_NODE_HEALTH_STABLE:-5}"
case "${HEALTH_STABLE}" in *[!0-9]*|"") HEALTH_STABLE=5 ;; esac

info() { printf '%s\n' "$*"; }
ok()   { printf '✓ %s\n' "$*"; }
warn() { printf '⚠ %s\n' "$*" >&2; }
die()  { printf '✕ خطا: %s\n' "$*" >&2; exit 1; }
die_conflict() {
    printf '✕ تعارض پورت — نصب قبل از هر تغییری متوقف شد.\n' >&2
    printf '%s\n' "${CONFLICT_REPORT}" >&2
    printf '%s\n' "هیچ سرویس دیگری متوقف یا دست‌کاری نشد و چیزی روی سرور تغییر نکرد." >&2
    printf '%s\n' "کد یک‌بارمصرف مصرف نشد. راه‌حل: برای نود مستقل یک IP آزاد دیگر با --ip بدهید، یا اگر روی همین IP چند نود می‌خواهید از حالت gateway و نود منطقی زیر همان gateway استفاده کنید، یا سرویس اشغال‌کننده را خودتان جابه‌جا کنید." >&2
    exit 2
}

cleanup() {
    [ -n "${TMP_BIN}" ] && [ -f "${TMP_BIN}" ] && rm -f "${TMP_BIN}"
    [ -n "${LISTENERS_FILE}" ] && [ -f "${LISTENERS_FILE}" ] && rm -f "${LISTENERS_FILE}"
    return 0
}
trap cleanup EXIT

usage() {
    cat <<'EOF'
RMD NODE — نصب ایزولهٔ نود روی سرور مشترک (اوبونتو/دبیان، با دسترسی root)

اتصال فقط با کد یک‌بارمصرف کوتاه‌عمر است: نصاب فقط کد را وارد می‌کند.
IP خودکار تشخیص داده می‌شود، دامنه اختیاری است، کلید/سرتیفیکیت نود خودش
ساخته می‌شود و نود outbound وصل می‌شود. خروجی نصب یعنی «منتظر تأیید مدیر
در پنل»؛ تا تأیید، سرویس کاربر نهایی روی 53/80/443 فعال نیست.

کنار پنل‌های دیگر و Sanaei/3x-ui و نودهای دیگر هیچ سرویس دیگری
stop/restart/kill نمی‌شود و فایروال/Docker/کرنل/کانفیگ دیگران دست
نمی‌خورد. preflight و --dry-run فقط‌خواندنی‌اند؛ تعارض پورت قبل از هر
تغییری و قبل از مصرف کد متوقف می‌کند.

دو حالت نصب:
  standalone   نود مستقل (dedicated) روی IP جدا؛ DNS 53، HTTP 80،
               HTTPS/SNI 443 روی همان IP دقیق.
  gateway      یک gateway روی یک IP؛ نودهای منطقی زیر آن در پنل تأیید
               می‌شوند و bind/پورت/کد جدا ندارند.

استفادهٔ معمول (فقط کد پرسیده می‌شود):
  sudo bash install-rmd-node.sh install
  sudo bash install-rmd-node.sh install --mode gateway   (اسم نود پرسیده می‌شود)

استفادهٔ کامل:
  sudo bash install-rmd-node.sh preflight [--name <نام>] [--mode standalone|gateway] [--ip <IP>]
  sudo bash install-rmd-node.sh install [--mode standalone|gateway]   (اسم نود پرسیده می‌شود)
                                        [--ip <IP>] [--domain <دامنه>|--no-domain]
                                        [--join-code-file <فایل>] [--dry-run]
  sudo bash install-rmd-node.sh join [--name <نام>] [--join-code-file <فایل>]
  sudo bash install-rmd-node.sh join --gateway <نام-gateway> --name <نام-نود-منطقی>
  sudo bash install-rmd-node.sh update [--name <نام>]  (آپدیت پنل خودکار اعمال می‌شود؛ این برای دستی است)
  sudo bash install-rmd-node.sh restart [--name <نام>]
  sudo bash install-rmd-node.sh status [--name <نام>] [--gateway <نام-gateway>]
  sudo bash install-rmd-node.sh usage [--name <نام>] [--gateway <نام-gateway>]
                        مصرف هر نود جدا روی همین سرور: نام نود، آنلاین/آفلاین،
                        مصرف امروز/این ماه/کل (بدون آی‌پی یا نام کاربر)
  sudo bash install-rmd-node.sh logs [--name <نام>] [--gateway <نام-gateway>] [--lines <عدد>]
  sudo bash install-rmd-node.sh uninstall [--name <نام>] [--gateway <نام-gateway>] [--keep-data] [--purge] [--yes]
  sudo bash install-rmd-node.sh list

گزینه‌ها:
  --name <نام>          نام نمونه (پیش‌فرض node1؛ حروف کوچک، عدد، خط تیره)
  --gateway <نام>       نود منطقی زیر این gateway (join/status/logs/uninstall)
  --mode <حالت>         standalone/dedicated (پیش‌فرض) یا gateway
  --join-code-file <فایل>
                        فایل حاوی کد یک‌بارمصرف (به‌جای پرسش مخفی)؛ کد در
                        آرگومان خط فرمان داده نمی‌شود تا در history/ps نماند
  --ip <IP>             فقط برای انتخاب دستی IP آزادِ نود مستقل بعدی؛ در
                        حالت معمول IP خودکار تشخیص داده می‌شود
  --public-ip <IP>      فقط پشت NAT، اگر IP عمومی با IP bind فرق دارد
  --panel-url <آدرس>    آدرس پنل RMD (همان که در صفحهٔ کد اتصال پنل نوشته
                        شده، مثل https://connect.example.com)؛ یا
                        RMD_PANEL_URL؛ اگر ندهید پرسیده می‌شود
  --domain <دامنه>      دامنهٔ اختیاری؛ اگر ندهید از hostname معتبر تشخیص
                        داده می‌شود و اگر نبود، نود بدون دامنه بالا می‌آید
  --no-domain           دامنهٔ تشخیص‌داده‌شده استفاده نشود
  --dry-run             فقط preflight؛ هیچ فایل/سرویسی تغییر نمی‌کند و کد
                        پرسیده/مصرف نمی‌شود
  --memory-max <سقف>    سقف RAM نمونه، مثل 768M یا 1G (پیش‌فرض 768M)
  --cpu-quota <درصد>    سقف CPU نمونه، مثل 100% (پیش‌فرض 100%)
  --disable-extra-ports فقط 53/80/443؛ پورت‌های 853/8443/5222/5223/2099/8393
                        گرفته نمی‌شوند
  --keep-data           در uninstall کانفیگ و دادهٔ نمونه بماند
  --purge               در uninstall کاربر سیستمی نمونه هم حذف شود
  --yes                 بدون پرسش تأیید ادامه بده
  --lines <عدد>         تعداد خط لاگ (پیش‌فرض 80)
  -h, --help            همین راهنما

کد از پرسش مخفی، RMD_NODE_JOIN_CODE یا --join-code-file گرفته می‌شود
(RMD_NODE_JOIN_TOKEN نام قدیمی و سازگار است) و هیچ‌جا چاپ نمی‌شود.
فایروال دست نمی‌خورد؛ 53 (UDP/TCP) و 80 و 443 را فقط روی IP نود خودتان
باز کنید. اجرای دوبارهٔ install با همان نام، آپدیت درجا و امن است.
EOF
}

# ------------------------------------------------------------------------------
# اعتبارسنجی ورودی‌ها
# ------------------------------------------------------------------------------
valid_name() {
    case "$1" in
        ""|*[!a-z0-9-]*|-*|*-) return 1 ;;
    esac
    [ "${#1}" -ge 1 ] && [ "${#1}" -le 20 ] || return 1
    case "$1" in [a-z]*) return 0 ;; *) return 1 ;; esac
}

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

valid_domain() {
    case "$1" in
        ""|.*|*.|*..*|-*|*[!a-z0-9.-]*) return 1 ;;
        *.*) return 0 ;;
        *) return 1 ;;
    esac
}

valid_port() {
    case "$1" in ""|*[!0-9]*) return 1 ;; esac
    [ "$1" -ge 1024 ] && [ "$1" -le 65535 ]
}

# مسیرهای یک نمونه (با پیشوند fake root برای تست؛ محتوای unit همیشه مسیر
# واقعی را دارد چون روی سرور واقعی ROOT خالی است).
instance_paths() { # instance_paths <name>
    INST_NAME="$1"
    INST_USER="rmd-node-$1"
    INST_UNIT="rmd-node-$1.service"
    INST_UPDATE_UNIT="rmd-node-$1-update.service"
    INST_UPDATE_PATH_UNIT="rmd-node-$1-update.path"
    INST_DIR_REAL="/opt/rmd-node-$1"
    INST_ETC_REAL="/etc/rmd-node-$1"
    INST_DIR="${ROOT}${INST_DIR_REAL}"
    INST_ETC="${ROOT}${INST_ETC_REAL}"
    INST_MANIFEST="${INST_DIR}/.rmd-node-instance"
    INST_CONFIG="${INST_DIR}/node.json"
    INST_DATA_DIR="${INST_DIR}/data"
    INST_CREDENTIAL_FILE="${INST_DATA_DIR}/node-credential.json"
    INST_STATUS_FILE="${INST_DATA_DIR}/status.json"
    INST_CERT_FILE="${INST_DIR}/certs/node.crt"
    INST_KEY_FILE="${INST_DIR}/certs/node.key"
    INST_ENV_FILE="${INST_ETC}/node.env"
    INST_UNIT_FILE="${ROOT}/etc/systemd/system/${INST_UNIT}"
    INST_UPDATE_UNIT_FILE="${ROOT}/etc/systemd/system/${INST_UPDATE_UNIT}"
    INST_UPDATE_PATH_FILE="${ROOT}/etc/systemd/system/${INST_UPDATE_PATH_UNIT}"
    INST_UPDATE_HELPER_REAL="${INST_ETC_REAL}/apply-staged-update.sh"
    INST_UPDATE_HELPER="${ROOT}${INST_UPDATE_HELPER_REAL}"
}

manifest_get() { # manifest_get <file> <key>
    [ -f "$1" ] || return 0
    sed -n "s/^$2=//p" "$1" | tail -n 1
}

random_hex() {
    if command -v openssl >/dev/null 2>&1; then
        openssl rand -hex "$1"
    else
        od -An -N"$1" -tx1 /dev/urandom | tr -d ' \n'
    fi
}

ask() { # ask <پیام> <مخفی:0/1> -> ASK_VALUE
    local prompt="$1" secret="${2:-0}"
    ASK_VALUE=""
    # فقط در اجرای تعاملی پرسیده می‌شود تا اجرای غیرتعاملی/تست گیر نکند.
    if [ -t 0 ] && [ -r /dev/tty ] && [ -w /dev/tty ]; then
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

confirm() { # confirm <پیام>
    [ "${ASSUME_YES}" = "1" ] && return 0
    ask "$1 [y/N] " 0
    case "${ASK_VALUE}" in y|Y|yes|YES|بله) return 0 ;; *) return 1 ;; esac
}

require_root() {
    if [ "${FAKE_ROOT}" = "1" ]; then
        return 0
    fi
    if [ "$(id -u)" -ne 0 ]; then
        die "این دستور باید با دسترسی root اجرا شود. دستور را با sudo اجرا کنید."
    fi
}

# ------------------------------------------------------------------------------
# Preflight فقط‌خواندنی: سیستم‌عامل، معماری، IPها، سرویس‌های موجود،
# پورت‌ها، systemd و دیسک. هیچ فایل و سرویسی در این مرحله تغییر نمی‌کند.
# ------------------------------------------------------------------------------
OS_PRETTY=""
detect_os_arch() {
    local os_release="${ROOT}/etc/os-release"
    [ -r "${os_release}" ] || die "سیستم‌عامل شناسایی نشد (/etc/os-release نیست). فقط اوبونتو و دبیان پشتیبانی می‌شوند."
    local ID="" VERSION_ID="" PRETTY_NAME=""
    # خواندن امن بدون source کردن فایل (فقط سه کلید لازم).
    ID="$(sed -n 's/^ID=//p' "${os_release}" | head -n 1 | tr -d '"')"
    VERSION_ID="$(sed -n 's/^VERSION_ID=//p' "${os_release}" | head -n 1 | tr -d '"')"
    PRETTY_NAME="$(sed -n 's/^PRETTY_NAME=//p' "${os_release}" | head -n 1 | tr -d '"')"
    OS_PRETTY="${PRETTY_NAME:-${ID}}"
    case "${ID}" in
        ubuntu)
            case "${VERSION_ID}" in
                2[0-9].*|[3-9][0-9].*) : ;;
                *) warn "نسخهٔ اوبونتو (${VERSION_ID:-نامشخص}) قدیمی است؛ اوبونتو 20.04 یا جدیدتر توصیه می‌شود." ;;
            esac
            ;;
        debian)
            case "${VERSION_ID}" in
                1[1-9]|[2-9][0-9]) : ;;
                *) warn "نسخهٔ دبیان (${VERSION_ID:-نامشخص}) قدیمی است؛ دبیان 11 یا جدیدتر توصیه می‌شود." ;;
            esac
            ;;
        *)
            die "سیستم‌عامل «${OS_PRETTY}» پشتیبانی نمی‌شود. فقط اوبونتو و دبیان."
            ;;
    esac
    case "$(uname -m)" in
        x86_64|amd64)  ARCH="amd64" ;;
        aarch64|arm64) ARCH="arm64" ;;
        *) die "معماری پردازنده «$(uname -m)» پشتیبانی نمی‌شود (فقط amd64 و arm64)." ;;
    esac
    case "${ARCH}" in
        amd64) RELEASE_SHA256="${RELEASE_SHA256_AMD64}" ;;
        arm64) RELEASE_SHA256="${RELEASE_SHA256_ARM64}" ;;
    esac
}

check_systemd() {
    command -v systemctl >/dev/null 2>&1 || die "systemd پیدا نشد؛ این نصب‌کننده به systemd نیاز دارد و بدون آن چیزی نصب نمی‌کند."
    if [ ! -d "${ROOT}/run/systemd/system" ]; then
        die "systemd در حال اجرا نیست (/run/systemd/system نیست)؛ نصب متوقف شد و چیزی تغییر نکرد."
    fi
}

# IPهای IPv4 سراسری همین سرور (فقط خواندن).
host_ipv4_list() {
    ip -o -4 addr show scope global 2>/dev/null | awk '{split($4, a, "/"); print a[1]}'
}

# IP پیش‌فرض خروجی همین سرور (فقط خواندن route؛ هیچ ترافیکی فرستاده نمی‌شود).
default_route_ipv4() {
    ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i=1;i<=NF;i++) if ($i=="src") {print $(i+1); exit}}'
}

is_private_ipv4() {
    case "$1" in
        10.*|192.168.*|169.254.*) return 0 ;;
        172.1[6-9].*|172.2[0-9].*|172.3[01].*) return 0 ;;
        *) return 1 ;;
    esac
}

# تشخیص خودکار IP: اول IP مسیر پیش‌فرض، وگرنه اولین IP سراسری. --ip فقط
# انتخاب دستیِ پیشرفته برای نود مستقل بعدی روی IP آزاد دیگر است.
resolve_bind_ip() {
    if [ -n "${BIND_IP}" ]; then
        IP_SOURCE="manual"
        return 0
    fi
    local ips candidate
    ips="$(host_ipv4_list)"
    [ -n "${ips}" ] || die "هیچ IP سراسری روی این سرور پیدا نشد (ip addr)؛ چیزی تغییر نکرد و کد مصرف نشد."
    candidate="$(default_route_ipv4)"
    case "
${ips}
" in
        *"
${candidate}
"*) BIND_IP="${candidate}" ;;
        *) BIND_IP="$(printf '%s\n' "${ips}" | head -n 1)" ;;
    esac
    valid_ipv4 "${BIND_IP}" || die "IP تشخیص‌داده‌شده معتبر نیست؛ چیزی تغییر نکرد و کد مصرف نشد."
    IP_SOURCE="auto"
}

# دامنه اختیاری: مقدار دستی، وگرنه hostname کامل و معتبر همین سرور.
# hostname محلی/بدون نقطه نادیده گرفته می‌شود و نود بدون دامنه کار می‌کند.
resolve_domain() {
    if [ "${NO_DOMAIN}" = "1" ]; then
        DOMAIN=""; DOMAIN_SOURCE="none"; return 0
    fi
    if [ "${DOMAIN_GIVEN}" = "1" ]; then
        DOMAIN="$(printf '%s' "${DOMAIN}" | tr '[:upper:]' '[:lower:]')"
        valid_domain "${DOMAIN}" || die "دامنهٔ «${DOMAIN}» معتبر نیست؛ فقط نام دامنه بدهید، بدون https:// و بدون پورت. دامنه اختیاری است و می‌توانید آن را ندهید."
        DOMAIN_SOURCE="manual"
        return 0
    fi
    if [ -n "${DOMAIN}" ]; then
        DOMAIN_SOURCE="existing"
        return 0
    fi
    local host=""
    host="$(hostname -f 2>/dev/null | head -n 1 | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')"
    case "${host}" in
        ""|localhost|*.local|*.lan|*.home|*.internal) DOMAIN="" ;;
        *)
            if valid_domain "${host}"; then DOMAIN="${host}"; else DOMAIN=""; fi
            ;;
    esac
    if [ -n "${DOMAIN}" ]; then DOMAIN_SOURCE="auto"; else DOMAIN_SOURCE="none"; fi
}

# وضعیت اتصال/تأیید از روی credential و status.json خود نود؛ محتوای
# credential خوانده/چاپ نمی‌شود، فقط بودنش بررسی می‌شود.
node_joined() {
    [ -f "${INST_CREDENTIAL_FILE}" ]
}

join_code_stored() {
    [ -f "${INST_ENV_FILE}" ] && grep -q '^WPDNS_NODE_JOIN_CODE=.\+' "${INST_ENV_FILE}"
}

status_json_bool() { # status_json_bool <key>
    [ -f "${INST_STATUS_FILE}" ] || return 1
    grep -Eq "\"$1\"[[:space:]]*:[[:space:]]*true" "${INST_STATUS_FILE}"
}

status_json_state() {
    [ -f "${INST_STATUS_FILE}" ] || return 0
    sed -n 's/.*"state"[[:space:]]*:[[:space:]]*"\([a-z-]*\)".*/\1/p' "${INST_STATUS_FILE}" | head -n 1
}

# خروجی: active | pending-approval | joining | not-joined
derive_join_state() {
    if node_joined; then
        if status_json_bool serving; then
            printf 'active'
        else
            printf 'pending-approval'
        fi
    elif join_code_stored; then
        printf 'joining'
    else
        printf 'not-joined'
    fi
}

print_join_state() { # print_join_state <state>
    case "$1" in
        active)
            ok "نود تأیید شده و سرویس کاربر نهایی روی ${BIND_IP} فعال است (DNS 53، HTTP 80، HTTPS/SNI 443)."
            ;;
        pending-approval)
            ok "اتصال outbound برقرار است؛ منتظر تأیید مدیر در پنل بمانید."
            info "تا تأیید مدیر، سرویس کاربر نهایی فعال نیست. بعد از تأیید، نود خودش روی همین IP سرویس می‌دهد و لازم نیست دوباره نصب کنید."
            ;;
        joining)
            ok "درخواست اتصال outbound در حال ارسال است؛ منتظر تأیید مدیر در پنل بمانید."
            info "تا تأیید مدیر، سرویس کاربر نهایی فعال نیست. وضعیت را با status ببینید؛ اگر کد منقضی شده بود، کد تازه بگیرید و join را دوباره اجرا کنید."
            ;;
        *)
            warn "نود هنوز وصل نشده است؛ کد یک‌بارمصرف تازه بگیرید و اجرا کنید: sudo bash install-rmd-node.sh join --name ${NAME}"
            info "تا اتصال و تأیید مدیر، سرویس کاربر نهایی فعال نیست."
            ;;
    esac
}

# فهرست شنونده‌های فعلی: proto<TAB>addr<TAB>port<TAB>pid<TAB>proc
collect_listeners() {
    LISTENERS_FILE="$(mktemp "${TMPDIR:-/tmp}/rmd-node-listeners.XXXXXX")"
    if ! command -v ss >/dev/null 2>&1; then
        die "ابزار ss پیدا نشد (بستهٔ iproute2). بدون بررسی پورت، روی سرور مشترک نصب نمی‌کنیم؛ اول iproute2 را نصب کنید."
    fi
    ss -H -lntup 2>/dev/null | awk '
        {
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
        }' > "${LISTENERS_FILE}"
}

# مالک یک شنونده: own (همین نمونه)، own-other (نمونهٔ RMD دیگر)، foreign.
listener_owner() { # listener_owner <pid> <proc>
    local pid="$1" cgroup_file=""
    if [ -n "${pid}" ]; then
        cgroup_file="${ROOT}/proc/${pid}/cgroup"
        if [ -r "${cgroup_file}" ]; then
            if [ -n "${NAME}" ] && grep -q "rmd-node-${NAME}\.service" "${cgroup_file}" 2>/dev/null; then
                printf 'own'; return 0
            fi
            if grep -q 'rmd-node-[a-z0-9-]*\.service' "${cgroup_file}" 2>/dev/null; then
                printf 'own-other'; return 0
            fi
        fi
    fi
    printf 'foreign'
}

# بررسی یک پورت روی IP انتخابی. خروجی: خط گزارش؛ تعارض در CONFLICTS شمرده
# می‌شود. شنوندهٔ wildcard (0.0.0.0 یا ::) روی همهٔ IPها حساب می‌شود و
# شنونده روی IP دیگر تعارض نیست.
check_port() { # check_port <proto> <port> <label>
    local proto="$1" port="$2" label="$3"
    local found=0 lproto laddr lport lpid lproc owner
    while IFS="$(printf '\t')" read -r lproto laddr lport lpid lproc; do
        [ "${lproto}" = "${proto}" ] || continue
        [ "${lport}" = "${port}" ] || continue
        case "${laddr}" in
            "${BIND_IP}"|"0.0.0.0"|"::"|"*"|"") : ;;
            *) continue ;;
        esac
        found=1
        owner="$(listener_owner "${lpid}" "${lproc}")"
        case "${owner}" in
            own)
                info "  ${proto}/${port} (${label}): در اختیار همین نمونه است (نصب دوباره/آپدیت)."
                ;;
            own-other)
                CONFLICTS=$((CONFLICTS + 1))
                CONFLICT_REPORT="${CONFLICT_REPORT}
  - ${proto}/${port} (${label}) روی ${BIND_IP} در اختیار یک نمونهٔ RMD دیگر روی همین IP است. روی یک IP فقط یک gateway می‌تواند 53/80/443 را بگیرد؛ نود بعدی را به‌صورت نود منطقی زیر همان gateway اضافه کنید: join --gateway <نام-gateway> --name <نام-نود> (بدون کد جدا؛ تأیید در پنل)"
                ;;
            *)
                CONFLICTS=$((CONFLICTS + 1))
                CONFLICT_REPORT="${CONFLICT_REPORT}
  - ${proto}/${port} (${label}) روی ${BIND_IP} اشغال است${lproc:+ (پروسه: ${lproc}${lpid:+، pid ${lpid}})}. این سرویس دست‌نخورده می‌ماند."
                ;;
        esac
    done < "${LISTENERS_FILE}"
    if [ "${found}" = "0" ]; then
        info "  ${proto}/${port} (${label}): روی ${BIND_IP} آزاد است."
    fi
}

# نمونه‌های RMD موجود روی همین سرور (از روی manifestها؛ فقط خواندن).
scan_instances() {
    local dir manifest iname imode iip
    for dir in "${ROOT}"/opt/rmd-node-*; do
        [ -d "${dir}" ] || continue
        manifest="${dir}/.rmd-node-instance"
        [ -f "${manifest}" ] || continue
        iname="$(manifest_get "${manifest}" name)"
        imode="$(manifest_get "${manifest}" mode)"
        iip="$(manifest_get "${manifest}" ip)"
        printf '%s\t%s\t%s\n' "${iname}" "${imode}" "${iip}"
    done
}

known_services_report() {
    local units="" found="" name
    if command -v systemctl >/dev/null 2>&1; then
        units="$(systemctl list-units --type=service --state=running --no-legend --no-pager 2>/dev/null | awk '{print $1}')"
    fi
    for name in marzban x-ui 3x-ui sanaei hiddify docker nginx apache2 caddy haproxy systemd-resolved named unbound rmd-panel whiteprivatedns; do
        case "
${units}
" in
            *"
${name}"*) found="${found} ${name}" ;;
        esac
    done
    local rmd_units
    rmd_units="$(printf '%s\n' "${units}" | grep -E '^rmd-node-[a-z0-9-]+\.service$' | tr '\n' ' ' || true)"
    if [ -n "${found}" ] || [ -n "${rmd_units}" ]; then
        info "سرویس‌های موجود روی این سرور (همه دست‌نخورده می‌مانند):${found}${rmd_units:+ | نمونه‌های RMD: ${rmd_units}}"
    else
        info "سرویس شناخته‌شدهٔ دیگری در حال اجرا دیده نشد."
    fi
    if command -v docker >/dev/null 2>&1; then
        local containers
        containers="$(timeout 5 docker ps --format '{{.Names}}' 2>/dev/null | tr '\n' ' ' || true)"
        [ -n "${containers}" ] && info "کانتینرهای Docker در حال اجرا (دست‌نخورده): ${containers}"
    fi
}

resources_report() {
    # منابع: RAM/CPU فقط خوانده می‌شود؛ کمبود شدید قبل از هر تغییری
    # متوقف می‌کند، کمبود خفیف فقط هشدار است.
    local mem_kb="" cpus=""
    if [ -r /proc/meminfo ]; then
        mem_kb="$(awk '/^MemAvailable:/ {print $2}' /proc/meminfo 2>/dev/null)"
    fi
    case "${mem_kb}" in
        ""|*[!0-9]*) warn "RAM آزاد خوانده نشد." ;;
        *)
            info "RAM آزاد: $((mem_kb / 1024))MB"
            if [ "${mem_kb}" -lt 262144 ]; then
                die "RAM آزاد کمتر از 256MB است؛ نصب متوقف شد و چیزی تغییر نکرد."
            fi
            if [ "${mem_kb}" -lt 524288 ]; then
                warn "RAM آزاد کمتر از 512MB است؛ کنار پنل‌های دیگر ممکن است کند شود."
            fi
            ;;
    esac
    cpus="$(nproc 2>/dev/null || echo "")"
    case "${cpus}" in
        ""|*[!0-9]*) : ;;
        *) info "هستهٔ CPU: ${cpus}" ;;
    esac
    if [ -r /proc/loadavg ]; then
        info "Load میانگین: $(cut -d' ' -f1-3 /proc/loadavg 2>/dev/null)"
    fi
}

disk_report() {
    local target="${ROOT}/opt"
    [ -d "${target}" ] || target="${ROOT:-/}"
    local avail_kb avail_mb
    avail_kb="$(df -Pk "${target}" 2>/dev/null | awk 'NR==2 {print $4}')"
    case "${avail_kb}" in ""|*[!0-9]*) warn "فضای آزاد دیسک خوانده نشد."; return 0 ;; esac
    avail_mb=$((avail_kb / 1024))
    info "فضای آزاد دیسک: ${avail_mb}MB"
    if [ "${avail_mb}" -lt 512 ]; then
        die "فضای آزاد دیسک کمتر از 512MB است؛ نصب متوقف شد و چیزی تغییر نکرد."
    fi
    if [ "${avail_mb}" -lt 2048 ]; then
        warn "فضای آزاد دیسک کمتر از 2GB است؛ برای لاگ و بکاپ نمونه جا کم می‌آورید."
    fi
}

# Preflight کامل. اگر تعارض باشد با کد ۲ و گزارش فارسی تمام می‌شود؛ در این
# مرحله هیچ تغییری روی سرور داده نشده است.
run_preflight() {
    detect_os_arch
    check_systemd
    info "بررسی فقط‌خواندنی (preflight) — در این مرحله هیچ چیزی تغییر نمی‌کند."
    info "سیستم‌عامل: ${OS_PRETTY} | معماری: ${ARCH} | حالت: ${MODE}"
    if [ "${IP_SOURCE}" = "auto" ]; then
        info "IP نود خودکار تشخیص داده شد: ${BIND_IP}"
    elif [ -n "${BIND_IP}" ]; then
        info "IP نود دستی انتخاب شده است: ${BIND_IP}"
    fi
    if [ -n "${DOMAIN}" ]; then
        info "دامنهٔ نود (${DOMAIN_SOURCE}): ${DOMAIN}"
    else
        info "دامنه‌ای تشخیص داده نشد؛ دامنه اختیاری است و نود بدون آن وصل می‌شود."
    fi
    local ips
    ips="$(host_ipv4_list)"
    if [ -z "${ips}" ]; then
        die "هیچ IP سراسری روی این سرور پیدا نشد (ip addr). نصب متوقف شد."
    fi
    info "IPهای این سرور: $(printf '%s' "${ips}" | tr '\n' ' ')"
    case "
${ips}
" in
        *"
${BIND_IP}
"*) ok "IP انتخابی ${BIND_IP} روی همین سرور هست و نود فقط روی همین IP bind می‌شود." ;;
        *)
            die "IP انتخابی ${BIND_IP} روی این سرور نیست و چیزی تغییر نکرد و کد مصرف نشد. بدون --ip اجرا کنید تا IP خودکار تشخیص داده شود؛ فقط پشت NAT، IP داخلی را با --ip و IP عمومی را با --public-ip بدهید و 53/80/443 را فوروارد کنید."
            ;;
    esac
    known_services_report
    resources_report
    disk_report
    collect_listeners

    CONFLICTS=0
    CONFLICT_REPORT=""
    info "وضعیت پورت‌های لازم روی ${BIND_IP}:"
    check_port udp 53 "DNS"
    check_port tcp 53 "DNS"
    check_port tcp 80 "HTTP"
    check_port tcp 443 "HTTPS/SNI"
    if [ "${DISABLE_EXTRA}" = "1" ]; then
        info "  پورت‌های اضافه (853/8443/5222/5223/2099/8393) خاموش‌اند و گرفته نمی‌شوند."
    else
        if command -v openssl >/dev/null 2>&1 || { [ -n "${NAME}" ] && [ -f "${ROOT}/opt/rmd-node-${NAME}/certs/node.crt" ]; }; then
            check_port tcp 853 "DNS-over-TLS"
            check_port tcp 8443 "DNS-over-HTTPS"
        else
            info "  openssl نیست؛ کلید/سرتیفیکیت ساخته نمی‌شود و DoT/DoH (853/8443) خاموش می‌ماند، ولی اتصال و 53/80/443 کار می‌کند."
        fi
        check_port tcp 5222 "چت بازی"
        check_port tcp 5223 "چت بازی TLS"
        check_port tcp 2099 "بازی"
        check_port tcp 8393 "بازی"
    fi

    # نمونهٔ RMD دیگری روی همین IP (حتی اگر الان متوقف باشد) یعنی هنگام
    # روشن‌شدن روی 53/80/443 به هم می‌خورند؛ از همین حالا جلویش گرفته می‌شود.
    local iname imode iip
    while IFS="$(printf '\t')" read -r iname imode iip; do
        [ -n "${iname}" ] || continue
        [ "${iname}" = "${NAME}" ] && continue
        if [ "${iip}" = "${BIND_IP}" ]; then
            CONFLICTS=$((CONFLICTS + 1))
            CONFLICT_REPORT="${CONFLICT_REPORT}
  - نمونهٔ RMD «${iname}» (حالت ${imode}) از قبل روی IP ${BIND_IP} ثبت شده است. روی یک IP فقط یک gateway/نود مستقل می‌تواند 53/80/443 را بگیرد؛ این نود را منطقی زیر همان gateway اضافه کنید یا IP جدا بدهید."
        fi
    done <<EOF_SCAN
$(scan_instances)
EOF_SCAN

    if [ "${CONFLICTS}" -gt 0 ]; then
        die_conflict
    fi
    ok "preflight سالم است: پورت‌های لازم روی ${BIND_IP} آزادند، سرویس‌های دیگر دست‌نخورده می‌مانند و تا اینجا کد مصرف نشده است."
}

# ------------------------------------------------------------------------------
# دریافت باینری: دانلود HTTPS با checksum ثابت و اجباری. هیچ overrideای
# برای منبع یا checksum وجود ندارد.
# ------------------------------------------------------------------------------
fetch_binary() {
    TMP_BIN="$(mktemp "${TMPDIR:-/tmp}/rmd-node-bin.XXXXXX")"
    if [ "${FAKE_ROOT}" = "1" ] && [ -n "${RMD_NODE_TEST_BINARY:-}" ]; then
        # فقط در fake root تست: باینری آزمایشی محلی. در حالت واقعی این مسیر
        # وجود ندارد و دانلود با checksum اجباری انجام می‌شود.
        cp -f "${RMD_NODE_TEST_BINARY}" "${TMP_BIN}" || die "باینری آزمایشی تست کپی نشد."
        chmod 0755 "${TMP_BIN}"
        return 0
    fi
    command -v curl >/dev/null 2>&1 || die "curl پیدا نشد؛ برای دانلود باینری لازم است (apt-get install curl) و نصب‌کننده خودش چیزی نصب نمی‌کند تا روی سرور مشترک تغییری ندهد."
    command -v sha256sum >/dev/null 2>&1 || die "sha256sum پیدا نشد (بستهٔ coreutils)؛ بدون بررسی checksum نصب نمی‌کنیم."
    local url="${RELEASE_URL//\{arch\}/${ARCH}}"
    info "در حال دانلود باینری نود (${ARCH})…"
    curl -fL --retry 3 --connect-timeout 15 --proto '=https' --tlsv1.2 \
        -o "${TMP_BIN}" "${url}" \
        || die "دانلود باینری ناموفق بود. اینترنت سرور را بررسی کنید؛ چیزی روی سرور تغییر نکرد."
    [ -s "${TMP_BIN}" ] || die "فایل دانلودشده خالی است؛ چیزی نصب نشد."
    local actual
    actual="$(sha256sum "${TMP_BIN}" | awk '{print $1}')"
    if [ "${actual}" != "${RELEASE_SHA256}" ]; then
        die "checksum فایل دانلودشده با مقدار مورد انتظار یکی نیست؛ فایل نصب نشد و چیزی تغییر نکرد."
    fi
    ok "checksum باینری درست است."
    local magic
    magic="$(od -An -N4 -tx1 "${TMP_BIN}" | tr -d ' \n')"
    [ "${magic}" = "7f454c46" ] || die "فایل دانلودشده باینری لینوکسی نیست؛ نصب متوقف شد."
    chmod 0755 "${TMP_BIN}"
    if command -v timeout >/dev/null 2>&1; then
        timeout 5 "${TMP_BIN}" -version >/dev/null 2>&1 \
            || die "باینری روی این سرور اجرا نشد (معماری یا فایل اشتباه). نصب متوقف شد و چیزی تغییر نکرد."
    fi
}

# ------------------------------------------------------------------------------
# تولید کانفیگ و unit فقط برای همین نمونه.
# ------------------------------------------------------------------------------
# کانفیگ نود (node.json)؛ آدرس پنل در آن هست ولی هیچ credentialی نیست. کد
# یک‌بارمصرف فقط در env با دسترسی 0600 می‌نشیند و بعد از join پاک می‌شود.
write_node_config() { # write_node_config <path>
    local path="$1"
    local mode="dedicated"
    [ "${MODE}" = "gateway" ] && mode="gateway"
    local game_tls=5223 game_xmpp=5222 riot_rtm=2099 riot_patch=8393
    if [ "${DISABLE_EXTRA}" = "1" ]; then
        game_tls=-1; game_xmpp=-1; riot_rtm=-1; riot_patch=-1
    fi
    local tls_block=""
    if [ "${DISABLE_EXTRA}" != "1" ] && [ "${CERT_READY}" = "1" ]; then
        tls_block=",
  \"tls\": {
    \"cert_file\": \"${INST_DIR_REAL}/certs/node.crt\",
    \"key_file\": \"${INST_DIR_REAL}/certs/node.key\",
    \"dot_port\": 853,
    \"doh_port\": 8443
  }"
    fi
    local domain_block=""
    [ -n "${DOMAIN}" ] && domain_block="
  \"domain\": \"${DOMAIN}\","
    cat > "${path}.new" <<EOF
{
  "instance_id": "${INSTANCE_ID}",
  "mode": "${mode}",
  "name": "${NAME}",
  "panel_url": "${PANEL_URL}",
  "bind_ip": "${BIND_IP}",
  "public_ip": "${PUBLIC_IP:-${BIND_IP}}",${domain_block}
  "data_dir": "${INST_DIR_REAL}/data",
  "log_file": "${INST_DIR_REAL}/logs/node.log",
  "dns_port": 53,
  "http_port": 80,
  "https_port": 443,
  "game_chat_tls_port": ${game_tls},
  "game_chat_xmpp_port": ${game_xmpp},
  "riot_rtm_port": ${riot_rtm},
  "riot_patcher_port": ${riot_patch},
  "heartbeat_interval_sec": 30${tls_block}
}
EOF
    chmod 0600 "${path}.new"
    chown "${INST_USER}:${INST_USER}" "${path}.new" 2>/dev/null || true
    mv -f "${path}.new" "${path}"
}

# کلید و سرتیفیکیت خود نود همین‌جا ساخته می‌شود؛ نصاب هیچ سرتیفیکیتی وارد
# نمی‌کند. سرتیفیکیت خودامضاست (هویت نود برای DoT/DoH) و گواهی عمومی CA
# نیست. در نصب دوباره، جفت موجود حفظ می‌شود تا هویت نود عوض نشود.
ensure_node_certificate() {
    CERT_READY=0
    if [ -s "${INST_CERT_FILE}" ] && [ -s "${INST_KEY_FILE}" ]; then
        chmod 0644 "${INST_CERT_FILE}"
        chmod 0600 "${INST_KEY_FILE}"
        chown "${INST_USER}:${INST_USER}" "${INST_CERT_FILE}" "${INST_KEY_FILE}" 2>/dev/null || true
        CERT_READY=1
        return 0
    fi
    if ! command -v openssl >/dev/null 2>&1; then
        warn "openssl پیدا نشد؛ کلید/سرتیفیکیت نود ساخته نشد و DoT/DoH خاموش می‌ماند. اتصال با کد و سرویس 53/80/443 بعد از تأیید مدیر کار می‌کند."
        return 0
    fi
    local cn="${DOMAIN:-${NAME}}"
    local san="IP:${BIND_IP}"
    [ -n "${DOMAIN}" ] && san="${san},DNS:${DOMAIN}"
    local tmp_key="${INST_CERT_FILE}.key.new" tmp_cert="${INST_CERT_FILE}.new"
    rm -f "${tmp_key}" "${tmp_cert}"
    if ! openssl req -x509 -newkey rsa:2048 -nodes \
            -keyout "${tmp_key}" -out "${tmp_cert}" -days 825 \
            -subj "/CN=${cn}" -addext "subjectAltName=${san}" >/dev/null 2>&1; then
        # openssl قدیمی‌تر بدون -addext: همان جفت بدون SAN ساخته می‌شود.
        rm -f "${tmp_key}" "${tmp_cert}"
        openssl req -x509 -newkey rsa:2048 -nodes \
            -keyout "${tmp_key}" -out "${tmp_cert}" -days 825 \
            -subj "/CN=${cn}" >/dev/null 2>&1 \
            || { warn "ساخت کلید/سرتیفیکیت نود ناموفق بود."; return 1; }
    fi
    chmod 0600 "${tmp_key}"
    chmod 0644 "${tmp_cert}"
    chown "${INST_USER}:${INST_USER}" "${tmp_key}" "${tmp_cert}" 2>/dev/null || true
    mv -f "${tmp_key}" "${INST_KEY_FILE}"
    mv -f "${tmp_cert}" "${INST_CERT_FILE}"
    CERT_READY=1
    ok "کلید و سرتیفیکیت خود نود ساخته شد (بدون واردکردن دستی سرتیفیکیت)."
}

write_unit() { # write_unit <path>
    local path="$1"
    cat > "${path}" <<EOF
[Unit]
Description=RMD NODE ${INST_NAME} (${MODE}, bind ${BIND_IP}, outbound join, pending approval until enabled)
After=network.target network-online.target
Wants=network-online.target
StartLimitIntervalSec=300
StartLimitBurst=5

[Service]
Type=simple
User=${INST_USER}
Group=${INST_USER}
WorkingDirectory=${INST_DIR_REAL}
EnvironmentFile=${INST_ETC_REAL}/node.env
Environment=WHITEPRIVATEDNS_UPDATE_CHECK=0
ExecStart=${INST_DIR_REAL}/bin/rmd-node node -config ${INST_DIR_REAL}/node.json
Restart=on-failure
RestartSec=5s
TimeoutStopSec=15s
SyslogIdentifier=rmd-node-${INST_NAME}
LogRateLimitIntervalSec=30s
LogRateLimitBurst=1000
LimitNOFILE=65535
MemoryMax=${MEMORY_MAX}
MemoryHigh=${MEMORY_MAX}
CPUQuota=${CPU_QUOTA}
CPUWeight=50
IOWeight=50
TasksMax=512
OOMPolicy=continue
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
ProtectSystem=strict
ReadWritePaths=${INST_DIR_REAL}
ProtectHome=true
PrivateTmp=true
PrivateDevices=true

[Install]
WantedBy=multi-user.target
EOF
    chmod 0644 "${path}"
}

# آپدیت خودکار از پنل: agent باینری را با checksum در data آماده می‌کند؛
# path unit همان نمونه تغییر متادیتا را می‌بیند و oneshot root یک helper
# ریشه‌مالک (نه باینری نمونه) را اجرا می‌کند تا باینری staged هرگز با
# دسترسی root اجرا نشود؛ helper فقط همین نمونه را با health check و
# rollback آپدیت می‌کند. نصاب لازم نیست.
write_update_units() {
    mkdir -p "${INST_ETC}"
    chmod 0750 "${INST_ETC}"
    cat > "${INST_UPDATE_HELPER}.new" <<'HELPER'
#!/bin/bash
# Root-owned staged-update applier for one RMD node instance.
# The staged binary only ever runs as the instance service user;
# this helper (written by the installer, root-owned) swaps it in,
# restarts only this instance, health-checks and rolls back.
set -u
DIR="__DIR__"
UNIT="__UNIT__"
META="${DIR}/data/update-staged.json"
STAGED="${DIR}/data/rmd-node.update"
BIN="${DIR}/bin/rmd-node"
STATUS="${DIR}/data/status.json"
[ -f "${META}" ] || exit 0
want="$(sed -n 's/.*"sha256"[[:space:]]*:[[:space:]]*"\([0-9a-fA-F]\{64\}\)".*/\1/p' "${META}" | head -n 1 | tr 'A-F' 'a-f')"
if [ -z "${want}" ] || [ ! -f "${STAGED}" ]; then
    echo "staged update metadata incomplete; nothing changed" >&2
    exit 1
fi
got="$(sha256sum "${STAGED}" | awk '{print $1}')"
if [ "${got}" != "${want}" ]; then
    echo "staged update checksum mismatch; current binary untouched" >&2
    exit 1
fi
current="$(sha256sum "${BIN}" 2>/dev/null | awk '{print $1}')"
if [ "${current}" = "${want}" ]; then
    rm -f "${STAGED}" "${META}"
    exit 0
fi
install_atomic() {
    local src="$1" dst="$2" tmp="${dst}.rmd-new-$$"
    cp -f "${src}" "${tmp}" && chmod 0755 "${tmp}" && chown root:root "${tmp}" 2>/dev/null; mv -f "${tmp}" "${dst}"
}
health() {
    local since="$1" deadline=$(( $(date +%s) + 45 )) stable=0 now mtime
    while :; do
        now="$(date +%s)"
        mtime="$(stat -c %Y "${STATUS}" 2>/dev/null || echo 0)"
        if systemctl is-active --quiet "${UNIT}" && [ "${mtime}" -ge $((since - 2)) ]; then
            stable=$((stable + 1))
            [ "${stable}" -ge 3 ] && return 0
        else
            stable=0
            if systemctl is-failed --quiet "${UNIT}"; then
                return 1
            fi
        fi
        [ "${now}" -ge "${deadline}" ] && return 1
        sleep 1
    done
}
install_atomic "${BIN}" "${BIN}.prev" || exit 1
install_atomic "${STAGED}" "${BIN}" || exit 1
since="$(date +%s)"
if systemctl restart "${UNIT}" && health "${since}"; then
    rm -f "${STAGED}" "${META}"
    exit 0
fi
echo "update failed health check; rolling back" >&2
install_atomic "${BIN}.prev" "${BIN}" || exit 1
since="$(date +%s)"
systemctl restart "${UNIT}" || true
mv -f "${META}" "${META}.failed" 2>/dev/null || true
health "${since}" || { echo "rolled back but service still unhealthy" >&2; exit 1; }
exit 1
HELPER
    sed -i "s|__DIR__|${INST_DIR_REAL}|g; s|__UNIT__|${INST_UNIT}|g" "${INST_UPDATE_HELPER}.new"
    chmod 0755 "${INST_UPDATE_HELPER}.new"
    chown root:root "${INST_UPDATE_HELPER}.new" 2>/dev/null || true
    mv -f "${INST_UPDATE_HELPER}.new" "${INST_UPDATE_HELPER}"
    cat > "${INST_UPDATE_UNIT_FILE}.new" <<EOF
[Unit]
Description=RMD NODE ${INST_NAME} automatic staged update
After=network.target

[Service]
Type=oneshot
ExecStart=/bin/bash ${INST_UPDATE_HELPER_REAL}
TimeoutStartSec=180s
SyslogIdentifier=rmd-node-${INST_NAME}-update
ProtectSystem=strict
ReadWritePaths=${INST_DIR_REAL}
ProtectHome=true
PrivateTmp=true
EOF
    chmod 0644 "${INST_UPDATE_UNIT_FILE}.new"
    mv -f "${INST_UPDATE_UNIT_FILE}.new" "${INST_UPDATE_UNIT_FILE}"
    cat > "${INST_UPDATE_PATH_FILE}.new" <<EOF
[Unit]
Description=RMD NODE ${INST_NAME} staged update watcher

[Path]
PathChanged=${INST_DIR_REAL}/data/update-staged.json
Unit=${INST_UPDATE_UNIT}

[Install]
WantedBy=multi-user.target
EOF
    chmod 0644 "${INST_UPDATE_PATH_FILE}.new"
    mv -f "${INST_UPDATE_PATH_FILE}.new" "${INST_UPDATE_PATH_FILE}"
}

write_manifest() {
    cat > "${INST_MANIFEST}.new" <<EOF
name=${INST_NAME}
mode=${MODE}
ip=${BIND_IP}
ip_source=${IP_SOURCE:-manual}
public_ip=${PUBLIC_IP:-${BIND_IP}}
domain=${DOMAIN}
domain_source=${DOMAIN_SOURCE:-none}
instance_id=${INSTANCE_ID}
user=${INST_USER}
unit=${INST_UNIT}
extra_ports=$([ "${DISABLE_EXTRA}" = "1" ] && printf 'disabled' || printf 'enabled')
memory_max=${MEMORY_MAX}
cpu_quota=${CPU_QUOTA}
cert_ready=${CERT_READY}
join_state=${JOIN_STATE}
installer_version=${INSTALLER_VERSION}
EOF
    chmod 0644 "${INST_MANIFEST}.new"
    mv -f "${INST_MANIFEST}.new" "${INST_MANIFEST}"
}

# env فقط برای رساندن کد یک‌بارمصرف به باینری است (0600، مالک root؛ systemd
# آن را قبل از اجرای سرویس با کاربر نمونه می‌خواند). بعد از join موفق، کد
# از env پاک می‌شود و credential بلندمدت را خود نود در data نگه می‌دارد.
ensure_env_file() {
    mkdir -p "${INST_ETC}"
    chmod 0750 "${INST_ETC}"
    if [ ! -f "${INST_ENV_FILE}" ]; then
        printf '# RMD node environment; join code is removed after a successful join.\n' > "${INST_ENV_FILE}"
    fi
    chmod 0600 "${INST_ENV_FILE}"
    chown root:root "${INST_ENV_FILE}" 2>/dev/null || true
}

write_join_code_env() {
    ensure_env_file
    local tmp="${INST_ENV_FILE}.new"
    grep -Ev '^(WPDNS_NODE_JOIN_CODE|RMD_NODE_JOIN_CODE|RMD_NODE_JOIN_TOKEN|[A-Z_]*ACTIVATION_KEY)=' \
        "${INST_ENV_FILE}" > "${tmp}" || true
    printf 'WPDNS_NODE_JOIN_CODE=%s\n' "${JOIN_CODE}" >> "${tmp}"
    chmod 0600 "${tmp}"
    chown root:root "${tmp}" 2>/dev/null || true
    mv -f "${tmp}" "${INST_ENV_FILE}"
    chmod 0600 "${INST_ENV_FILE}"
}

scrub_join_code_env() {
    [ -f "${INST_ENV_FILE}" ] || return 0
    local tmp="${INST_ENV_FILE}.new"
    grep -Ev '^(WPDNS_NODE_JOIN_CODE|RMD_NODE_JOIN_CODE|RMD_NODE_JOIN_TOKEN|[A-Z_]*ACTIVATION_KEY)=' \
        "${INST_ENV_FILE}" > "${tmp}" || true
    if [ ! -s "${tmp}" ]; then
        printf '# RMD node environment; join code removed after join.\n' > "${tmp}"
    fi
    chmod 0600 "${tmp}"
    chown root:root "${tmp}" 2>/dev/null || true
    mv -f "${tmp}" "${INST_ENV_FILE}"
    chmod 0600 "${INST_ENV_FILE}"
}

# بعد از شروع سرویس، مدت کوتاهی منتظر credential می‌مانیم تا کد مصرف‌شده
# از env پاک شود. نبودنش یعنی اتصال هنوز کامل نشده؛ کد برای تلاش دوبارهٔ
# همان نمونه می‌ماند و خروجی همچنان pending approval است.
wait_for_join() {
    local waited=0
    while :; do
        if node_joined; then
            scrub_join_code_env
            JOIN_STATE="$(derive_join_state)"
            return 0
        fi
        [ "${waited}" -ge "${JOIN_WAIT_SECONDS}" ] && break
        sleep 1
        waited=$((waited + 1))
    done
    JOIN_STATE="$(derive_join_state)"
    return 0
}

service_stays_up() {
    local stable=0 attempt=0 limit=$((HEALTH_STABLE + 40))
    [ "${HEALTH_STABLE}" -eq 0 ] && HEALTH_STABLE=1
    while [ "${attempt}" -lt "${limit}" ]; do
        attempt=$((attempt + 1))
        if systemctl is-active --quiet "${INST_UNIT}" 2>/dev/null; then
            stable=$((stable + 1))
            [ "${stable}" -ge "${HEALTH_STABLE}" ] && return 0
        else
            stable=0
            # اگر سرویس failed شده، صبر بیشتر فایده ندارد.
            if [ "${attempt}" -gt 3 ] && systemctl is-failed --quiet "${INST_UNIT}" 2>/dev/null; then
                return 1
            fi
        fi
        [ "${attempt}" -lt "${limit}" ] && sleep 1
    done
    return 1
}

# ------------------------------------------------------------------------------
# نصب / آپدیت درجا. ترتیب امن: preflight، دانلود و بررسی، بعد تغییرات —
# و تغییرات فقط داخل پوشه و unit همین نمونه است.
# ------------------------------------------------------------------------------
check_foreign_collision() {
    EXISTING=0
    if [ -f "${INST_MANIFEST}" ]; then
        local mname
        mname="$(manifest_get "${INST_MANIFEST}" name)"
        [ "${mname}" = "${NAME}" ] || die "manifest موجود در ${INST_DIR_REAL} متعلق به نمونهٔ دیگری است؛ چیزی دست نخورد."
        EXISTING=1
        return 0
    fi
    if [ -e "${INST_DIR}" ] || [ -e "${INST_UNIT_FILE}" ] || [ -e "${INST_UPDATE_UNIT_FILE}" ] || [ -e "${INST_UPDATE_PATH_FILE}" ] || [ -e "${INST_ETC}" ]; then
        die "مسیر ${INST_DIR_REAL} یا unit ${INST_UNIT} از قبل هست ولی manifest نمونهٔ RMD ندارد؛ برای اینکه به فایل دیگران آسیب نزنیم متوقف شدیم. نام دیگری انتخاب کنید یا آن مسیر را خودتان بررسی کنید."
    fi
    if id "${INST_USER}" >/dev/null 2>&1; then
        die "کاربر ${INST_USER} از قبل هست ولی نمونه‌ای با این نام ثبت نشده است؛ نام دیگری انتخاب کنید. چیزی تغییر نکرد."
    fi
}

rollback_fresh() {
    warn "برگشت نصب تازه: فقط فایل‌ها و سرویس همین نمونه («${NAME}») پاک می‌شود."
    systemctl stop "${INST_UPDATE_PATH_UNIT}" >/dev/null 2>&1 || true
    systemctl disable "${INST_UPDATE_PATH_UNIT}" >/dev/null 2>&1 || true
    systemctl stop "${INST_UNIT}" >/dev/null 2>&1 || true
    systemctl disable "${INST_UNIT}" >/dev/null 2>&1 || true
    rm -f "${INST_UNIT_FILE}" "${INST_UPDATE_UNIT_FILE}" "${INST_UPDATE_PATH_FILE}"
    systemctl daemon-reload >/dev/null 2>&1 || true
    rm -rf "${INST_DIR}" "${INST_ETC}"
    if [ "${CREATED_USER}" = "1" ]; then
        userdel "${INST_USER}" >/dev/null 2>&1 || true
    fi
}

restore_existing_backup() { # restore_existing_backup <backup_dir>
    local backup_dir="$1"
    systemctl stop "${INST_UNIT}" >/dev/null 2>&1 || true
    if [ -f "${INST_DIR}/bin/rmd-node.prev" ]; then
        mv -f "${INST_DIR}/bin/rmd-node.prev" "${INST_DIR}/bin/rmd-node"
        chmod 0755 "${INST_DIR}/bin/rmd-node"
    fi
    if [ -n "${backup_dir}" ] && [ -f "${backup_dir}/unit.prev" ]; then
        cp -f "${backup_dir}/unit.prev" "${INST_UNIT_FILE}"
    fi
    if [ -n "${backup_dir}" ] && [ -f "${backup_dir}/manifest.prev" ]; then
        cp -f "${backup_dir}/manifest.prev" "${INST_MANIFEST}"
    fi
    if [ -n "${backup_dir}" ] && [ -f "${backup_dir}/node.json" ]; then
        cp -f "${backup_dir}/node.json" "${INST_CONFIG}"
        chmod 0600 "${INST_CONFIG}"
        chown "${INST_USER}:${INST_USER}" "${INST_CONFIG}" 2>/dev/null || true
    fi
    if [ -n "${backup_dir}" ] && [ -f "${backup_dir}/node.env" ]; then
        mkdir -p "${INST_ETC}"
        cp -f "${backup_dir}/node.env" "${INST_ENV_FILE}"
        chmod 0600 "${INST_ENV_FILE}"
    fi
    systemctl daemon-reload >/dev/null 2>&1 || true
}

# prompt_node_name: هنگام نصب، اگر اسم نود با --name داده نشده باشد از
# نصاب پرسیده می‌شود (از ترمینال، حتی وقتی اسکریپت با curl پایپ شده).
# خالی یعنی node1. در اجرای غیرتعاملی (بدون ترمینال) همان node1 می‌ماند
# تا نصب خودکار گیر نکند.
prompt_node_name() {
    [ -n "${NAME}" ] && return 0
    local answer=""
    if (exec 3<>/dev/tty) 2>/dev/null; then
        printf 'اسم نود را وارد کنید [node1]: ' > /dev/tty
        IFS= read -r answer < /dev/tty || answer=""
    elif [ -t 0 ]; then
        printf 'اسم نود را وارد کنید [node1]: '
        IFS= read -r answer || answer=""
    fi
    # trim spaces
    answer="$(printf '%s' "${answer}" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
    NAME="${answer:-node1}"
    valid_name "${NAME}" || die "نام نود معتبر نیست: «${NAME}» (حروف کوچک انگلیسی، عدد و خط تیره، شروع با حرف، حداکثر ۲۰ نویسه)."
}

cmd_install() {
    require_root
    valid_name "${NAME}" || die "نام نمونه معتبر نیست: فقط حروف کوچک انگلیسی، عدد و خط تیره، شروع با حرف، حداکثر ۲۰ نویسه (مثل node1)."
    if [ -n "${BIND_IP}" ]; then
        valid_ipv4 "${BIND_IP}" || die "IP معتبر نیست: «${BIND_IP}». بدون --ip اجرا کنید تا IP خودکار تشخیص داده شود."
    fi
    if [ -n "${PUBLIC_IP}" ]; then
        valid_ipv4 "${PUBLIC_IP}" || die "IP عمومی معتبر نیست: «${PUBLIC_IP}»."
    fi
    if [ -n "${WEB_PORT}" ]; then
        warn "گزینهٔ --web-port قدیمی است و نادیده گرفته می‌شود؛ نود پنل محلی و پورت مدیریتی ورودی ندارد."
        WEB_PORT=""
    fi
    case "${MEMORY_MAX}" in *[!0-9KMG]*|"") die "سقف حافظه معتبر نیست؛ مثل 768M یا 1G بدهید." ;; esac
    case "${CPU_QUOTA}" in *[!0-9%]*|"") die "سقف CPU معتبر نیست؛ مثل 100% بدهید." ;; esac

    instance_paths "${NAME}"
    check_foreign_collision

    # مقادیر نمونهٔ موجود حفظ می‌شود تا نصب دوباره idempotent باشد و هویت،
    # IP، دامنه، credential، داده و سرتیفیکیت نود بی‌دلیل عوض نشود.
    local old_mode="" old_ip=""
    if [ "${EXISTING}" = "1" ]; then
        old_mode="$(manifest_get "${INST_MANIFEST}" mode)"
        old_ip="$(manifest_get "${INST_MANIFEST}" ip)"
        if [ "${MODE_GIVEN}" != "1" ] && [ -n "${old_mode}" ]; then
            MODE="${old_mode}"
        fi
        if [ -z "${BIND_IP}" ] && [ -n "${old_ip}" ]; then
            BIND_IP="${old_ip}"; IP_SOURCE="existing"
        fi
        if [ "${DOMAIN_GIVEN}" != "1" ] && [ "${NO_DOMAIN}" != "1" ] && [ -z "${DOMAIN}" ]; then
            DOMAIN="$(manifest_get "${INST_MANIFEST}" domain)"
        fi
        if [ -z "${PUBLIC_IP}" ]; then
            PUBLIC_IP="$(manifest_get "${INST_MANIFEST}" public_ip)"
        fi
        INSTANCE_ID="$(manifest_get "${INST_MANIFEST}" instance_id)"
        if [ "${DISABLE_EXTRA_GIVEN}" != "1" ] \
            && [ "$(manifest_get "${INST_MANIFEST}" extra_ports)" = "disabled" ]; then
            DISABLE_EXTRA=1
        fi
        if [ "${MEMORY_GIVEN}" != "1" ] && [ -n "$(manifest_get "${INST_MANIFEST}" memory_max)" ]; then
            MEMORY_MAX="$(manifest_get "${INST_MANIFEST}" memory_max)"
        fi
        if [ "${CPU_GIVEN}" != "1" ] && [ -n "$(manifest_get "${INST_MANIFEST}" cpu_quota)" ]; then
            CPU_QUOTA="$(manifest_get "${INST_MANIFEST}" cpu_quota)"
        fi
        if [ "${old_mode}" = "gateway" ] && [ "${MODE}" = "standalone" ]; then
            if [ -d "${INST_DIR}/nodes" ] && [ -n "$(ls -A "${INST_DIR}/nodes" 2>/dev/null)" ]; then
                die "این نمونه gateway است و نود منطقی زیرش ثبت شده؛ تبدیل به standalone بدون حذف آن نودها ممکن نیست. چیزی تغییر نکرد و کد مصرف نشد."
            fi
        fi
        if node_joined && [ -n "${old_mode}" ] && [ "${old_mode}" != "${MODE}" ]; then
            die "این نود قبلاً وصل شده و حالت آن (${old_mode}) را نمی‌شود با install عوض کرد؛ چیزی تغییر نکرد و کد مصرف نشد."
        fi
    fi
    if [ -z "${INSTANCE_ID}" ] && [ -f "${INST_CONFIG}" ]; then
        INSTANCE_ID="$(sed -n 's/.*"instance_id"[[:space:]]*:[[:space:]]*"\([A-Za-z0-9._-]*\)".*/\1/p' "${INST_CONFIG}" | head -n 1)"
    fi
    [ -n "${INSTANCE_ID}" ] || INSTANCE_ID="node-${NAME}-$(random_hex 8)"

    resolve_bind_ip
    resolve_domain
    if [ -z "${PUBLIC_IP}" ]; then
        PUBLIC_IP="${BIND_IP}"
        if is_private_ipv4 "${BIND_IP}"; then
            warn "IP تشخیص‌داده‌شده خصوصی است (${BIND_IP})؛ اگر پشت NAT هستید، IP عمومی را با --public-ip بدهید و 53/80/443 را فوروارد کنید."
        fi
    fi

    # اول preflight فقط‌خواندنی؛ تعارض یعنی هیچ تغییری و کد مصرف نمی‌شود.
    run_preflight

    if [ "${DRY_RUN}" = "1" ]; then
        ok "dry-run تمام شد: نمونهٔ «${NAME}» (${MODE}) روی ${BIND_IP} قابل نصب است."
        info "هیچ فایل یا سرویسی تغییر نکرد و کد یک‌بارمصرف پرسیده/مصرف نشد."
        info "برای نصب واقعی: sudo bash install-rmd-node.sh install --mode ${MODE} (اسم نود و کد پرسیده می‌شود)"
        return 0
    fi

    # دانلود و بررسی checksum قبل از هر تغییری روی سرور.
    fetch_binary

    # کد فقط بعد از preflight موفق خوانده می‌شود. نود وصل‌شده کد تازه
    # نمی‌خواهد و کد اضافه ذخیره/مصرف نمی‌شود.
    local have_code=0
    if node_joined; then
        if [ -n "${JOIN_CODE}" ] || [ -n "${JOIN_CODE_FILE}" ]; then
            warn "این نود قبلاً وصل شده است؛ کد داده‌شده ذخیره یا مصرف نمی‌شود."
        fi
        JOIN_CODE=""; JOIN_CODE_FILE=""
        read_panel_url 0
    else
        read_join_code 0
        [ -n "${JOIN_CODE}" ] && have_code=1
    fi

    # از اینجا تغییرات شروع می‌شود؛ فقط داخل همین نمونه.
    if ! id "${INST_USER}" >/dev/null 2>&1; then
        useradd --system --no-create-home --home-dir "${INST_DIR_REAL}" \
            --shell /usr/sbin/nologin "${INST_USER}" \
            || die "ساخت کاربر سیستمی ${INST_USER} ناموفق بود."
        CREATED_USER=1
        ok "کاربر سیستمی ${INST_USER} ساخته شد."
    fi

    mkdir -p "${INST_DIR}/bin" "${INST_DIR}/data" "${INST_DIR}/certs" \
        "${INST_DIR}/logs" "${INST_DIR}/run" "${INST_DIR}/backups"
    if [ "${MODE}" = "gateway" ]; then
        mkdir -p "${INST_DIR}/nodes"
        chmod 0700 "${INST_DIR}/nodes"
    fi
    chmod 0750 "${INST_DIR}" "${INST_DIR}/bin" "${INST_DIR}/logs"
    chmod 0700 "${INST_DIR}/data" "${INST_DIR}/certs" "${INST_DIR}/run" "${INST_DIR}/backups"
    chown "${INST_USER}:${INST_USER}" "${INST_DIR}" "${INST_DIR}/data" \
        "${INST_DIR}/certs" "${INST_DIR}/logs" "${INST_DIR}/run" 2>/dev/null || true
    chown root:root "${INST_DIR}/bin" "${INST_DIR}/backups" 2>/dev/null || true

    # بکاپ قبل از آپدیت، فقط فایل‌های همین نمونه. credential/data کپی
    # نمی‌شود و در rollback هم دست نمی‌خورد.
    local backup_dir=""
    if [ "${EXISTING}" = "1" ]; then
        backup_dir="${INST_DIR}/backups/pre-update-$(date +%Y%m%d-%H%M%S)"
        mkdir -p "${backup_dir}"
        chmod 0700 "${backup_dir}"
        local f
        for f in node.json config.json; do
            if [ -f "${INST_DIR}/${f}" ]; then
                cp -a "${INST_DIR}/${f}" "${backup_dir}/${f}"
                chmod 0600 "${backup_dir}/${f}"
            fi
        done
        [ -f "${INST_DIR}/bin/rmd-node" ] && cp -f "${INST_DIR}/bin/rmd-node" "${INST_DIR}/bin/rmd-node.prev"
        [ -f "${INST_UNIT_FILE}" ] && cp -f "${INST_UNIT_FILE}" "${backup_dir}/unit.prev"
        [ -f "${INST_MANIFEST}" ] && cp -f "${INST_MANIFEST}" "${backup_dir}/manifest.prev"
        if [ -f "${INST_ENV_FILE}" ]; then
            cp -f "${INST_ENV_FILE}" "${backup_dir}/node.env"
            chmod 0600 "${backup_dir}/node.env"
        fi
        ok "بکاپ قبل از آپدیت گرفته شد: ${INST_DIR_REAL}/backups/ (محلی؛ ارسالش نکنید)"
        # فقط ۳ بکاپ آخر همین نمونه نگه داشته می‌شود.
        # shellcheck disable=SC2012
        ls -1dt "${INST_DIR}/backups"/pre-update-* 2>/dev/null | tail -n +4 | while IFS= read -r old_backup; do
            case "${old_backup}" in
                "${INST_DIR}/backups/pre-update-"*) rm -rf "${old_backup}" ;;
            esac
        done
    fi

    if ! ensure_node_certificate; then
        if [ "${EXISTING}" = "1" ]; then
            restore_existing_backup "${backup_dir}"
            die "ساخت سرتیفیکیت ناموفق بود و نمونه به وضعیت قبلی خودش برگشت؛ سرویس دیگری لمس نشد."
        fi
        rollback_fresh
        die "ساخت سرتیفیکیت ناموفق بود و نصب تازه فقط با پاک‌کردن فایل‌های خودش برگشت؛ سرویس‌های دیگر دست‌نخورده ماندند."
    fi
    write_node_config "${INST_CONFIG}"
    ok "کانفیگ نود ساخته شد (bind دقیق روی ${BIND_IP}؛ دامنه: ${DOMAIN:-ندارد})."

    ensure_env_file
    if [ "${have_code}" = "1" ]; then
        write_join_code_env
        JOIN_CODE=""
    elif node_joined; then
        scrub_join_code_env
    fi
    JOIN_STATE="$(derive_join_state)"
    write_manifest

    # جایگزینی اتمیک باینری همین نمونه؛ سرویس‌های دیگر لمس نمی‌شوند.
    systemctl stop "${INST_UNIT}" >/dev/null 2>&1 || true
    cp -f "${TMP_BIN}" "${INST_DIR}/bin/rmd-node.new"
    chmod 0755 "${INST_DIR}/bin/rmd-node.new"
    chown root:root "${INST_DIR}/bin/rmd-node.new" 2>/dev/null || true
    mv -f "${INST_DIR}/bin/rmd-node.new" "${INST_DIR}/bin/rmd-node"

    mkdir -p "${ROOT}/etc/systemd/system"
    write_unit "${INST_UNIT_FILE}.new"
    mv -f "${INST_UNIT_FILE}.new" "${INST_UNIT_FILE}"
    write_update_units
    systemctl daemon-reload || die "systemctl daemon-reload ناموفق بود."
    systemctl enable "${INST_UPDATE_PATH_UNIT}" >/dev/null 2>&1 || true
    systemctl start "${INST_UPDATE_PATH_UNIT}" >/dev/null 2>&1 || true

    local should_start=0
    if node_joined || [ "${have_code}" = "1" ] || join_code_stored; then
        should_start=1
    fi
    if [ "${should_start}" = "1" ]; then
        systemctl enable "${INST_UNIT}" >/dev/null 2>&1 || true
        if ! systemctl restart "${INST_UNIT}" || ! service_stays_up; then
            if [ "${EXISTING}" = "1" ]; then
                warn "نسخهٔ جدید بالا نیامد؛ برگشت خودکار به نسخهٔ قبلی همین نمونه…"
                restore_existing_backup "${backup_dir}"
                if systemctl restart "${INST_UNIT}" && service_stays_up; then
                    die "آپدیت ناموفق بود و نمونه به نسخهٔ قبلی برگشت و الان فعال است. داده و credential دست نخورده‌اند و سرویس دیگری لمس نشد. لاگ: bash install-rmd-node.sh logs --name ${NAME}"
                fi
                die "آپدیت ناموفق بود و نسخهٔ قبلی هم بالا نیامد. بکاپ در ${INST_DIR_REAL}/backups/ هست؛ چیزی را دستی پاک نکنید. لاگ: bash install-rmd-node.sh logs --name ${NAME}"
            fi
            rollback_fresh
            die "سرویس نمونه شروع نشد و نصب تازه به‌طور کامل برگشت (فقط فایل‌های همین نمونه پاک شد؛ سرویس‌های دیگر دست‌نخورده ماندند). علت معمول: پورت در لحظهٔ شروع گرفته شده یا کد/اتصال outbound. preflight را دوباره اجرا کنید."
        fi
        wait_for_join
        write_manifest
    else
        # بدون کد و بدون credential، سرویس را روشن نمی‌کنیم تا کرش‌لوپ
        # نسازد و سرویس کاربر نهایی هم فعال نشود.
        systemctl disable "${INST_UNIT}" >/dev/null 2>&1 || true
        JOIN_STATE="not-joined"
        write_manifest
    fi

    echo
    ok "نصب نمونهٔ «${NAME}» تمام شد (حالت: ${MODE})."
    info "  IP نود: ${BIND_IP} (${IP_SOURCE}) | دامنه: ${DOMAIN:-ندارد} | DNS: 53 (UDP/TCP) | HTTP: 80 | HTTPS/SNI: 443"
    if [ "${DISABLE_EXTRA}" = "1" ]; then
        info "  پورت‌های اضافه خاموش‌اند؛ بعد از تأیید فقط 53/80/443 گرفته می‌شود."
    elif [ "${CERT_READY}" = "1" ]; then
        info "  پورت‌های اضافهٔ همین IP بعد از تأیید: 853 (DoT)، 8443 (DoH)، 5222، 5223، 2099، 8393"
    else
        info "  DoT/DoH خاموش است؛ پورت‌های بازی همین IP بعد از تأیید: 5222، 5223، 2099، 8393"
    fi
    info "  پوشه: ${INST_DIR_REAL} | سرویس: ${INST_UNIT} | کاربر: ${INST_USER}"
    info "  سقف منابع: حافظه ${MEMORY_MAX}، CPU ${CPU_QUOTA}"
    if [ "${MODE}" = "gateway" ]; then
        info "  نودهای منطقی زیر این gateway کد و bind جدا ندارند؛ در پنل زیر همین gateway تأیید می‌شوند:"
        info "    sudo bash install-rmd-node.sh join --gateway ${NAME} --name <نام-نود>"
    fi
    print_join_state "${JOIN_STATE}"
    info "  در فایروال خودتان فقط روی IP ${BIND_IP} پورت‌های 53 (UDP/TCP) و 80 و 443 را باز کنید؛ نصب‌کننده فایروال را دست نزد و پورت مدیریتی ورودی وجود ندارد."
    info "  وضعیت: bash install-rmd-node.sh status --name ${NAME} | لاگ: bash install-rmd-node.sh logs --name ${NAME}"
    info "  سرویس‌های دیگر این سرور دست‌نخورده ماندند."
}

# آپدیت آماده‌شده از پنل: agent باینری را با بررسی SHA-256 در data
# نمونه آماده می‌کند؛ اعمال فقط اینجاست: بکاپ باینری فعلی، تعویض،
# restart فقط همین نمونه، بررسی سلامت و rollback خودکار در خطا.
staged_update_ready() {
    [ -f "${INST_DATA_DIR}/rmd-node.update" ] && \
        [ -f "${INST_DATA_DIR}/update-staged.json" ]
}

apply_staged_update() {
    local staged="${INST_DATA_DIR}/rmd-node.update"
    local meta="${INST_DATA_DIR}/update-staged.json"
    local bin="${INST_DIR}/bin/rmd-node"
    local want got version
    want="$(sed -n 's/.*"sha256"[[:space:]]*:[[:space:]]*"\([0-9a-fA-F]*\)".*/\1/p' "${meta}" | head -n 1 | tr 'A-F' 'a-f')"
    version="$(sed -n 's/.*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "${meta}" | head -n 1)"
    case "${want}" in
        ""|*[!0-9a-f]*)
            die "متادیتای آپدیت آماده خراب است؛ چیزی تغییر نکرد. فایل‌های update در data نمونه را بررسی کنید." ;;
    esac
    [ "${#want}" -eq 64 ] || die "SHA-256 آپدیت آماده معتبر نیست؛ چیزی تغییر نکرد."
    got="$(sha256sum "${staged}" 2>/dev/null | awk '{print $1}')"
    if [ "${got}" != "${want}" ]; then
        die "checksum آپدیت آماده نمی‌خواند؛ باینری فعلی دست‌نخورده ماند و چیزی اعمال نشد."
    fi
    [ -f "${bin}" ] || die "باینری فعلی نمونه پیدا نشد؛ آپدیت اعمال نشد."
    cp -f "${bin}" "${bin}.prev"
    chmod 0755 "${bin}.prev"
    install -m 0755 "${staged}" "${bin}.new"
    mv -f "${bin}.new" "${bin}"
    info "آپدیت آمادهٔ نسخهٔ ${version:-نامشخص} اعمال شد؛ فقط سرویس همین نمونه restart می‌شود."
    if systemctl restart "${INST_UNIT}" && service_stays_up; then
        rm -f "${staged}" "${meta}"
        ok "آپدیت نسخهٔ ${version:-نامشخص} سالم بالا آمد؛ باینری قبلی در bin/rmd-node.prev ماند."
        return 0
    fi
    warn "نسخهٔ جدید سالم بالا نیامد؛ rollback به باینری قبلی…"
    mv -f "${bin}.prev" "${bin}"
    chmod 0755 "${bin}"
    systemctl restart "${INST_UNIT}" >/dev/null 2>&1 || true
    if service_stays_up; then
        die "آپدیت برگشت و نسخهٔ قبلی دوباره سالم است؛ آپدیت آماده برای بررسی ماند."
    fi
    die "آپدیت برگشت ولی سرویس هنوز سالم نیست؛ لاگ را ببینید: bash install-rmd-node.sh logs --name ${NAME}"
}

cmd_restart() {
    require_root
    valid_name "${NAME}" || die "نام نمونه معتبر نیست."
    instance_paths "${NAME}"
    [ -f "${INST_MANIFEST}" ] || die "نمونه‌ای با نام «${NAME}» پیدا نشد."
    if staged_update_ready; then
        apply_staged_update
        return 0
    fi
    info "restart فقط سرویس همین نمونه (${INST_UNIT})؛ سرویس دیگری لمس نمی‌شود."
    systemctl restart "${INST_UNIT}" || die "restart نمونه ناموفق بود؛ لاگ: bash install-rmd-node.sh logs --name ${NAME}"
    service_stays_up || die "سرویس بعد از restart سالم نماند؛ لاگ: bash install-rmd-node.sh logs --name ${NAME}"
    ok "نمونهٔ «${NAME}» restart شد و سالم است."
}

cmd_update() {
    require_root
    valid_name "${NAME}" || die "نام نمونه معتبر نیست."
    instance_paths "${NAME}"
    [ -f "${INST_MANIFEST}" ] || die "نمونه‌ای با نام «${NAME}» پیدا نشد؛ اول install کنید."
    MODE="$(manifest_get "${INST_MANIFEST}" mode)"
    [ "${MODE}" = "gateway" ] || MODE="standalone"
    BIND_IP="$(manifest_get "${INST_MANIFEST}" ip)"
    IP_SOURCE="existing"
    PUBLIC_IP="$(manifest_get "${INST_MANIFEST}" public_ip)"
    DOMAIN="$(manifest_get "${INST_MANIFEST}" domain)"
    info "آپدیت نمونهٔ «${NAME}» (حالت ${MODE}، IP ${BIND_IP})؛ فقط همین نمونه لمس می‌شود و کد تازه لازم نیست."
    if staged_update_ready; then
        apply_staged_update
        return 0
    fi
    cmd_install
}

# ------------------------------------------------------------------------------
# join: اتصال outbound با کد یک‌بارمصرف کوتاه‌عمر. کد فقط در env همان نمونه
# (0600) می‌نشیند، بعد از join موفق پاک می‌شود و هیچ‌جا چاپ نمی‌شود. نود
# منطقی کد جدا ندارد و زیر gateway در پنل تأیید می‌شود.
# ------------------------------------------------------------------------------
# آدرس پنل: اعتبارسنجی https و پرسش تعاملی. در آپدیت درجا، آدرس قبلی از
# کانفیگ موجود خوانده می‌شود تا دوباره پرسیده نشود.
read_panel_url() { # read_panel_url <required:0/1>
    local required="${1:-1}"
    PANEL_URL="$(printf '%s' "${PANEL_URL}" | tr -d '[:space:]')"
    PANEL_URL="${PANEL_URL%/}"
    if [ -z "${PANEL_URL}" ] && [ -n "${INST_CONFIG:-}" ] && [ -f "${INST_CONFIG}" ]; then
        PANEL_URL="$(sed -n 's/.*"panel_url"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "${INST_CONFIG}" | head -n 1)"
    fi
    if [ -z "${PANEL_URL}" ]; then
        ask "آدرس پنل RMD را وارد کنید (همان که در صفحهٔ کد اتصال نوشته شده، مثل https://connect.example.com): " 0
        PANEL_URL="$(printf '%s' "${ASK_VALUE}" | tr -d '[:space:]')"
        ASK_VALUE=""
        PANEL_URL="${PANEL_URL%/}"
    fi
    if [ -z "${PANEL_URL}" ]; then
        if [ "${required}" = "1" ]; then
            die "آدرس پنل داده نشد. آن را از صفحهٔ کد اتصال در پنل بردارید و با --panel-url یا RMD_PANEL_URL بدهید. چیزی تغییر نکرد."
        fi
        return 0
    fi
    case "${PANEL_URL}" in
        https://*[A-Za-z0-9]*) ;;
        *) die "آدرس پنل باید با https:// شروع شود (مثل https://connect.example.com). چیزی تغییر نکرد." ;;
    esac
    case "${PANEL_URL}" in
        *[!A-Za-z0-9.:/_-]*)
            die "قالب آدرس پنل درست نیست؛ آن را دقیقاً از صفحهٔ کد اتصال کپی کنید. چیزی تغییر نکرد." ;;
    esac
}

read_join_code() { # read_join_code <required:0/1>
    local required="${1:-1}"
    if [ -n "${JOIN_CODE_FILE}" ]; then
        [ -r "${JOIN_CODE_FILE}" ] || die "فایل کد یک‌بارمصرف خوانده نشد؛ مسیر --join-code-file را بررسی کنید. چیزی تغییر نکرد."
        JOIN_CODE="$(head -n 1 "${JOIN_CODE_FILE}" | tr -d '[:space:]')"
        JOIN_CODE_FILE=""
    fi
    if [ -z "${JOIN_CODE}" ]; then
        if [ "${required}" = "1" ]; then
            ask "کد یک‌بارمصرف اتصال نود را وارد کنید (هنگام تایپ دیده نمی‌شود): " 1
        else
            ask "کد یک‌بارمصرف اتصال نود را وارد کنید (هنگام تایپ دیده نمی‌شود؛ خالی یعنی فعلاً بدون اتصال): " 1
        fi
        JOIN_CODE="$(printf '%s' "${ASK_VALUE}" | tr -d '[:space:]')"
        ASK_VALUE=""
    fi
    if [ -z "${JOIN_CODE}" ]; then
        if [ "${required}" = "1" ]; then
            die "کد یک‌بارمصرف داده نشد. کد را با پرسش مخفی، RMD_NODE_JOIN_CODE یا --join-code-file بدهید؛ در آرگومان خط فرمان ندهید."
        fi
        return 0
    fi
    case "${JOIN_CODE}" in
        *[!A-Za-z0-9._-]*)
            die "قالب کد یک‌بارمصرف درست نیست؛ کد را دوباره از پنل بگیرید. چیزی تغییر نکرد." ;;
    esac
    [ "${#JOIN_CODE}" -ge 6 ] || die "کد یک‌بارمصرف خیلی کوتاه است؛ احتمالاً ناقص کپی شده است."
    [ "${#JOIN_CODE}" -le 256 ] || die "کد یک‌بارمصرف بیش از حد بلند است؛ احتمالاً اشتباه کپی شده است."
    # با کد اتصال، آدرس پنل هم اجباری است.
    read_panel_url 1
}

logical_paths() { # logical_paths <gateway> <node>  (instance_paths gateway را صدا زده باشد)
    LOGICAL_DIR="${INST_DIR}/nodes/$2"
    LOGICAL_MANIFEST="${LOGICAL_DIR}/.rmd-node-logical"
    LOGICAL_ENV_FILE="${LOGICAL_DIR}/node.env"
}

cmd_join() {
    require_root
    valid_name "${NAME}" || die "نام نود معتبر نیست."
    if [ -n "${GATEWAY}" ]; then
        valid_name "${GATEWAY}" || die "نام gateway معتبر نیست."
        instance_paths "${GATEWAY}"
        [ -f "${INST_MANIFEST}" ] || die "gateway با نام «${GATEWAY}» پیدا نشد؛ اول آن را با --mode gateway نصب کنید."
        [ "$(manifest_get "${INST_MANIFEST}" mode)" = "gateway" ] \
            || die "نمونهٔ «${GATEWAY}» gateway نیست (standalone است)؛ نود منطقی فقط زیر gateway ثبت می‌شود."
        if [ -n "${JOIN_CODE}" ] || [ -n "${JOIN_CODE_FILE}" ]; then
            warn "نود منطقی کد جدا ندارد؛ کد داده‌شده ذخیره یا مصرف نمی‌شود."
            JOIN_CODE=""; JOIN_CODE_FILE=""
        fi
        logical_paths "${GATEWAY}" "${NAME}"
        mkdir -p "${LOGICAL_DIR}"
        chmod 0700 "${LOGICAL_DIR}"
        # رکورد قدیمی env نود منطقی (کلید نسخهٔ قبلی) پاک می‌شود؛ اتصال
        # واقعی نود منطقی از snapshot تأییدشدهٔ gateway می‌آید.
        rm -f "${LOGICAL_ENV_FILE}"
        cat > "${LOGICAL_MANIFEST}.new" <<EOF
name=${NAME}
gateway=${GATEWAY}
mode=logical
join_state=pending-approval
installer_version=${INSTALLER_VERSION}
EOF
        chmod 0644 "${LOGICAL_MANIFEST}.new"
        mv -f "${LOGICAL_MANIFEST}.new" "${LOGICAL_MANIFEST}"
        BIND_IP="$(manifest_get "${INST_MANIFEST}" ip)"
        ok "نود منطقی «${NAME}» زیر gateway «${GATEWAY}» ثبت شد؛ منتظر تأیید مدیر در پنل بمانید."
        info "این نود پروسه، bind، پورت و کد جدا ندارد؛ تا تأیید مدیر در پنل، سرویس کاربر نهایی آن فعال نیست."
        info "gateway و سرویس‌های دیگر restart یا دست‌کاری نشدند."
        return 0
    fi

    instance_paths "${NAME}"
    [ -f "${INST_MANIFEST}" ] || die "نمونه‌ای با نام «${NAME}» پیدا نشد؛ اول install کنید."
    BIND_IP="$(manifest_get "${INST_MANIFEST}" ip)"
    MODE="$(manifest_get "${INST_MANIFEST}" mode)"
    if node_joined; then
        if [ -n "${JOIN_CODE}" ] || [ -n "${JOIN_CODE_FILE}" ]; then
            warn "این نود قبلاً وصل شده است؛ کد داده‌شده ذخیره یا مصرف نمی‌شود."
            JOIN_CODE=""; JOIN_CODE_FILE=""
        fi
        scrub_join_code_env
        JOIN_STATE="$(derive_join_state)"
        print_join_state "${JOIN_STATE}"
        return 0
    fi

    read_join_code 1
    ensure_env_file
    local backup_env=""
    if [ -f "${INST_ENV_FILE}" ]; then
        backup_env="${INST_ENV_FILE}.prev"
        cp -f "${INST_ENV_FILE}" "${backup_env}"
        chmod 0600 "${backup_env}"
    fi
    write_join_code_env
    JOIN_CODE=""
    systemctl enable "${INST_UNIT}" >/dev/null 2>&1 || true
    if ! systemctl restart "${INST_UNIT}" || ! service_stays_up; then
        if [ -n "${backup_env}" ]; then
            mv -f "${backup_env}" "${INST_ENV_FILE}"
            chmod 0600 "${INST_ENV_FILE}"
        fi
        die "شروع اتصال ناموفق بود و تنظیم قبلی همین نمونه برگشت؛ سرویس دیگری لمس نشد. لاگ: bash install-rmd-node.sh logs --name ${NAME}"
    fi
    rm -f "${backup_env}"
    wait_for_join
    # manifest فقط وضعیت لحظهٔ join را نگه می‌دارد؛ status وضعیت زنده را
    # از credential/status.json می‌خواند.
    INSTANCE_ID="$(manifest_get "${INST_MANIFEST}" instance_id)"
    DOMAIN="$(manifest_get "${INST_MANIFEST}" domain)"
    DOMAIN_SOURCE="$(manifest_get "${INST_MANIFEST}" domain_source)"
    IP_SOURCE="$(manifest_get "${INST_MANIFEST}" ip_source)"
    PUBLIC_IP="$(manifest_get "${INST_MANIFEST}" public_ip)"
    CERT_READY="$(manifest_get "${INST_MANIFEST}" cert_ready)"
    [ "$(manifest_get "${INST_MANIFEST}" extra_ports)" = "disabled" ] && DISABLE_EXTRA=1
    MEMORY_MAX="$(manifest_get "${INST_MANIFEST}" memory_max)"; [ -n "${MEMORY_MAX}" ] || MEMORY_MAX="768M"
    CPU_QUOTA="$(manifest_get "${INST_MANIFEST}" cpu_quota)"; [ -n "${CPU_QUOTA}" ] || CPU_QUOTA="100%"
    write_manifest
    print_join_state "${JOIN_STATE}"
    info "اتصال مدیریت outbound است و پورت ورودی تازه‌ای باز نشد؛ سرویس دیگری هم لمس نشد."
}

# ------------------------------------------------------------------------------
# status / logs / list — فقط خواندن، با حذف credential از خروجی.
# ------------------------------------------------------------------------------
# حذف کلیدهای ذخیره‌شده و الگوهای credential از متن ورودی.
redact_stream() { # redact_stream <env-file...>
    local secrets_file
    secrets_file="$(mktemp "${TMPDIR:-/tmp}/rmd-node-secrets.XXXXXX")"
    chmod 0600 "${secrets_file}"
    printf '__rmd_no_secret_placeholder__\n' > "${secrets_file}"
    local f
    for f in "$@"; do
        if [ -f "${f}" ]; then
            sed -n 's/^\(WPDNS_NODE_JOIN_CODE\|RMD_NODE_JOIN_CODE\|RMD_NODE_JOIN_TOKEN\|[A-Z_]*ACTIVATION_KEY\)=//p' "${f}" >> "${secrets_file}"
        fi
    done
    awk '
        NR == FNR { if (length($0) >= 4) secrets[++n] = $0; next }
        {
            line = $0
            for (i = 1; i <= n; i++) {
                while ((pos = index(line, secrets[i])) > 0) {
                    line = substr(line, 1, pos - 1) "[حذف‌شده]" substr(line, pos + length(secrets[i]))
                }
            }
            gsub(/Authorization[=: ]+Bearer[ ]+[^ ]+/, "[حذف‌شده]", line)
            gsub(/(WPDNS_NODE_JOIN_CODE|RMD_NODE_JOIN_CODE|RMD_NODE_JOIN_TOKEN|[A-Z_]*ACTIVATION_KEY|join_code|node_credential|credential|api_key|admin_password|Authorization)[=: ]+[^ ]+/, "[حذف‌شده]", line)
            print line
        }' "${secrets_file}" -
    rm -f "${secrets_file}"
}

instance_env_files() {
    printf '%s\n' "${INST_ENV_FILE}"
    local d
    for d in "${INST_DIR}"/nodes/*/node.env; do
        [ -f "${d}" ] && printf '%s\n' "${d}"
    done
    return 0
}

cmd_status() {
    valid_name "${NAME}" || die "نام نود معتبر نیست."
    if [ -n "${GATEWAY}" ]; then
        valid_name "${GATEWAY}" || die "نام gateway معتبر نیست."
        instance_paths "${GATEWAY}"
        logical_paths "${GATEWAY}" "${NAME}"
        [ -f "${LOGICAL_MANIFEST}" ] || die "نود منطقی «${NAME}» زیر gateway «${GATEWAY}» پیدا نشد."
        info "نود منطقی: ${NAME}"
        info "  gateway: ${GATEWAY} (IP $(manifest_get "${INST_MANIFEST}" ip))"
        info "  پروسه/bind/پورت/کد جدا: ندارد؛ 53/80/443 فقط روی gateway است."
        info "  وضعیت: منتظر تأیید مدیر در پنل (pending approval)؛ تا تأیید، سرویس کاربر نهایی این نود فعال نیست."
        return 0
    fi
    instance_paths "${NAME}"
    [ -f "${INST_MANIFEST}" ] || die "نمونه‌ای با نام «${NAME}» پیدا نشد."
    local mode ip domain active enabled state node_state
    mode="$(manifest_get "${INST_MANIFEST}" mode)"
    ip="$(manifest_get "${INST_MANIFEST}" ip)"
    domain="$(manifest_get "${INST_MANIFEST}" domain)"
    BIND_IP="${ip}"
    active="$(systemctl is-active "${INST_UNIT}" 2>/dev/null || true)"
    enabled="$(systemctl is-enabled "${INST_UNIT}" 2>/dev/null || true)"
    state="$(derive_join_state)"
    node_state="$(status_json_state)"
    info "نمونه: ${NAME} (حالت: ${mode})"
    info "  IP و پورت‌ها: ${ip} — DNS 53 (UDP/TCP)، HTTP 80، HTTPS/SNI 443 | دامنه: ${domain:-ندارد}"
    info "  سرویس: ${INST_UNIT} | وضعیت پروسه: ${active:-نامشخص} | فعال‌سازی بوت: ${enabled:-نامشخص}"
    info "  پوشه: ${INST_DIR_REAL} | کاربر: ${INST_USER} | پورت مدیریتی ورودی: ندارد (outbound)"
    case "${state}" in
        active)
            info "  اتصال/تأیید: تأیید شده و سرویس کاربر نهایی فعال است${node_state:+ (state=${node_state})}."
            ;;
        pending-approval)
            info "  اتصال/تأیید: وصل شده و منتظر تأیید مدیر در پنل است (pending approval)${node_state:+ (state=${node_state})}؛ تا تأیید، سرویس کاربر نهایی فعال نیست."
            ;;
        joining)
            info "  اتصال/تأیید: کد یک‌بارمصرف ثبت شده و اتصال outbound در حال انجام است؛ منتظر تأیید مدیر در پنل بمانید و تا تأیید سرویس کاربر نهایی فعال نیست."
            ;;
        *)
            info "  اتصال/تأیید: هنوز وصل نشده است؛ با join و کد یک‌بارمصرف تازه وصل کنید. تا تأیید مدیر سرویس کاربر نهایی فعال نیست."
            ;;
    esac
    if [ "${mode}" = "gateway" ]; then
        local nodes="" d
        for d in "${INST_DIR}"/nodes/*; do
            [ -f "${d}/.rmd-node-logical" ] && nodes="${nodes} $(basename "${d}")"
        done
        info "  نودهای منطقی زیر این gateway:${nodes:- (هیچ‌کدام)}"
    fi
}

# usage: گزارش مصرف هر نود منطقی روی همین سرور، از باینری خود نمونه.
# خروجی فقط نام نود، آنلاین/آفلاین و مصرف امروز/این ماه/کل است؛ آی‌پی
# کاربر، نام کاربر و لینک اشتراک هیچ‌جا چاپ نمی‌شود.
cmd_usage() {
    valid_name "${NAME}" || die "نام نود معتبر نیست."
    if [ -n "${GATEWAY}" ]; then
        valid_name "${GATEWAY}" || die "نام gateway معتبر نیست."
        instance_paths "${GATEWAY}"
        logical_paths "${GATEWAY}" "${NAME}"
        [ -f "${LOGICAL_MANIFEST}" ] || die "نود منطقی «${NAME}» زیر gateway «${GATEWAY}» پیدا نشد."
        [ -f "${INST_MANIFEST}" ] || die "gateway با نام «${GATEWAY}» پیدا نشد."
        [ -x "${INST_DIR}/bin/rmd-node" ] || die "باینری نود پیدا نشد؛ اول update را اجرا کنید."
        "${INST_DIR}/bin/rmd-node" node usage -config "${INST_DIR}/node.json" -tenant "${NAME}"
        return $?
    fi
    instance_paths "${NAME}"
    [ -f "${INST_MANIFEST}" ] || die "نمونه‌ای با نام «${NAME}» پیدا نشد."
    [ -x "${INST_DIR}/bin/rmd-node" ] || die "باینری نود پیدا نشد؛ اول update را اجرا کنید."
    "${INST_DIR}/bin/rmd-node" node usage -config "${INST_DIR}/node.json"
}

cmd_logs() {
    valid_name "${NAME}" || die "نام نود معتبر نیست."
    case "${LOG_LINES}" in ""|*[!0-9]*) die "تعداد خط لاگ باید عدد باشد." ;; esac
    if [ -n "${GATEWAY}" ]; then
        valid_name "${GATEWAY}" || die "نام gateway معتبر نیست."
        instance_paths "${GATEWAY}"
        logical_paths "${GATEWAY}" "${NAME}"
        [ -f "${LOGICAL_MANIFEST}" ] || die "نود منطقی «${NAME}» زیر gateway «${GATEWAY}» پیدا نشد."
        info "نود منطقی «${NAME}» پروسه و لاگ جدا ندارد؛ لاگ gateway «${GATEWAY}» نشان داده می‌شود:"
    else
        instance_paths "${NAME}"
        [ -f "${INST_MANIFEST}" ] || die "نمونه‌ای با نام «${NAME}» پیدا نشد."
    fi
    local env_list
    env_list="$(instance_env_files)"
    # shellcheck disable=SC2086
    journalctl -u "${INST_UNIT}" -n "${LOG_LINES}" --no-pager 2>/dev/null \
        | redact_stream ${env_list}
}

cmd_list() {
    local found=0 iname imode iip
    while IFS="$(printf '\t')" read -r iname imode iip; do
        [ -n "${iname}" ] || continue
        found=1
        local active state
        active="$(systemctl is-active "rmd-node-${iname}.service" 2>/dev/null || true)"
        instance_paths "${iname}"
        state="$(derive_join_state)"
        info "${iname} | حالت: ${imode} | IP: ${iip} | سرویس: ${active:-نامشخص} | اتصال/تأیید: ${state}"
        if [ "${imode}" = "gateway" ]; then
            local d
            for d in "${ROOT}/opt/rmd-node-${iname}"/nodes/*; do
                [ -f "${d}/.rmd-node-logical" ] && info "  └ نود منطقی: $(basename "${d}") | pending approval"
            done
        fi
    done <<EOF_LIST
$(scan_instances)
EOF_LIST
    [ "${found}" = "1" ] || info "هیچ نمونهٔ RMD روی این سرور ثبت نشده است."
}

# ------------------------------------------------------------------------------
# uninstall: فقط همان نمونه/نود منطقی. سرویس و فایل دیگران لمس نمی‌شود.
# ------------------------------------------------------------------------------
cmd_uninstall() {
    require_root
    valid_name "${NAME}" || die "نام نود معتبر نیست."
    if [ -n "${GATEWAY}" ]; then
        valid_name "${GATEWAY}" || die "نام gateway معتبر نیست."
        instance_paths "${GATEWAY}"
        logical_paths "${GATEWAY}" "${NAME}"
        [ -f "${LOGICAL_MANIFEST}" ] || die "نود منطقی «${NAME}» زیر gateway «${GATEWAY}» پیدا نشد."
        confirm "نود منطقی «${NAME}» از زیر gateway «${GATEWAY}» حذف شود؟ خود gateway و نودهای دیگر دست‌نخورده می‌مانند." \
            || die "حذف لغو شد؛ چیزی تغییر نکرد."
        rm -rf "${LOGICAL_DIR}"
        ok "نود منطقی «${NAME}» حذف شد؛ gateway «${GATEWAY}» و سرویس‌های دیگر دست‌نخورده ماندند."
        return 0
    fi

    instance_paths "${NAME}"
    [ -f "${INST_MANIFEST}" ] || die "نمونه‌ای با نام «${NAME}» پیدا نشد؛ چیزی حذف نشد."
    local mode
    mode="$(manifest_get "${INST_MANIFEST}" mode)"
    if [ "${mode}" = "gateway" ] && [ -d "${INST_DIR}/nodes" ] \
        && [ -n "$(ls -A "${INST_DIR}/nodes" 2>/dev/null)" ]; then
        warn "این gateway نود منطقی زیرش دارد؛ با حذف gateway رکورد آن نودها هم پاک می‌شود."
    fi
    confirm "نمونهٔ «${NAME}» (${mode}) حذف شود؟ فقط سرویس و فایل‌های همین نمونه پاک می‌شود." \
        || die "حذف لغو شد؛ چیزی تغییر نکرد."

    systemctl stop "${INST_UPDATE_PATH_UNIT}" >/dev/null 2>&1 || true
    systemctl disable "${INST_UPDATE_PATH_UNIT}" >/dev/null 2>&1 || true
    systemctl stop "${INST_UNIT}" >/dev/null 2>&1 || true
    systemctl disable "${INST_UNIT}" >/dev/null 2>&1 || true
    rm -f "${INST_UNIT_FILE}" "${INST_UPDATE_UNIT_FILE}" "${INST_UPDATE_PATH_FILE}"
    systemctl daemon-reload >/dev/null 2>&1 || true
    rm -rf "${INST_ETC}"
    if [ "${KEEP_DATA}" = "1" ]; then
        rm -f "${INST_MANIFEST}"
        ok "سرویس نمونهٔ «${NAME}» حذف شد؛ کانفیگ و داده در ${INST_DIR_REAL} ماند (کد یک‌بارمصرف پاک شد)."
    else
        rm -rf "${INST_DIR}"
        ok "نمونهٔ «${NAME}» به‌طور کامل حذف شد."
    fi
    if [ "${PURGE}" = "1" ]; then
        if id "${INST_USER}" >/dev/null 2>&1; then
            userdel "${INST_USER}" >/dev/null 2>&1 \
                && ok "کاربر سیستمی ${INST_USER} هم حذف شد." \
                || warn "حذف کاربر ${INST_USER} ناموفق بود؛ دستی بررسی کنید."
        fi
    else
        info "کاربر سیستمی ${INST_USER} ماند (برای حذفش --purge بدهید)؛ سرویس‌های دیگر دست‌نخورده ماندند."
    fi
}

# ------------------------------------------------------------------------------
# ورودی خط فرمان
# ------------------------------------------------------------------------------
main() {
    if [ $# -eq 0 ]; then
        usage
        exit 1
    fi
    case "$1" in
        preflight|install|join|update|restart|status|usage|logs|uninstall|list)
            COMMAND="$1"; shift ;;
        -h|--help)
            usage; exit 0 ;;
        *)
            die "دستور ناشناخته: $1 (راهنما: --help)" ;;
    esac

    while [ $# -gt 0 ]; do
        case "$1" in
            --name)    [ $# -ge 2 ] || die "برای --name مقدار بدهید."; NAME="$2"; shift 2 ;;
            --gateway) [ $# -ge 2 ] || die "برای --gateway مقدار بدهید."; GATEWAY="$2"; shift 2 ;;
            --ip)      [ $# -ge 2 ] || die "برای --ip مقدار بدهید."; BIND_IP="$2"; shift 2 ;;
            --public-ip) [ $# -ge 2 ] || die "برای --public-ip مقدار بدهید."; PUBLIC_IP="$2"; shift 2 ;;
            --mode)
                [ $# -ge 2 ] || die "برای --mode مقدار بدهید."
                case "$2" in
                    standalone|dedicated) MODE="standalone"; MODE_GIVEN=1 ;;
                    gateway) MODE="gateway"; MODE_GIVEN=1 ;;
                    *) die "حالت «$2» معتبر نیست؛ standalone یا gateway بدهید." ;;
                esac
                shift 2 ;;
            --join-code-file) [ $# -ge 2 ] || die "برای --join-code-file مقدار بدهید."; JOIN_CODE_FILE="$2"; shift 2 ;;
            --panel-url) [ $# -ge 2 ] || die "برای --panel-url مقدار بدهید."; PANEL_URL="$2"; shift 2 ;;
            --join-code|--join-token)
                die "کد یک‌بارمصرف را در آرگومان خط فرمان ندهید (در history و فهرست پروسه‌ها می‌ماند)؛ از پرسش مخفی، RMD_NODE_JOIN_CODE یا --join-code-file استفاده کنید." ;;
            --domain)  [ $# -ge 2 ] || die "برای --domain مقدار بدهید."; DOMAIN="$2"; DOMAIN_GIVEN=1; shift 2 ;;
            --no-domain) NO_DOMAIN=1; DOMAIN=""; shift ;;
            --dry-run) DRY_RUN=1; shift ;;
            --web-port) [ $# -ge 2 ] || die "برای --web-port مقدار بدهید."; WEB_PORT="$2"; shift 2 ;;
            --memory-max) [ $# -ge 2 ] || die "برای --memory-max مقدار بدهید."; MEMORY_MAX="$2"; MEMORY_GIVEN=1; shift 2 ;;
            --cpu-quota) [ $# -ge 2 ] || die "برای --cpu-quota مقدار بدهید."; CPU_QUOTA="$2"; CPU_GIVEN=1; shift 2 ;;
            --lines)   [ $# -ge 2 ] || die "برای --lines مقدار بدهید."; LOG_LINES="$2"; shift 2 ;;
            --disable-extra-ports) DISABLE_EXTRA=1; DISABLE_EXTRA_GIVEN=1; shift ;;
            --keep-data) KEEP_DATA=1; shift ;;
            --purge)   PURGE=1; shift ;;
            --yes)     ASSUME_YES=1; shift ;;
            -h|--help) usage; exit 0 ;;
            *) die "گزینهٔ ناشناخته: $1 (راهنما: --help)" ;;
        esac
    done

    case "${COMMAND}" in
        preflight)
            [ -n "${NAME}" ] || NAME="node1"
            valid_name "${NAME}" || die "نام نمونه معتبر نیست."
            if [ -n "${BIND_IP}" ]; then
                valid_ipv4 "${BIND_IP}" || die "IP معتبر نیست: «${BIND_IP}». بدون --ip اجرا کنید تا IP خودکار تشخیص داده شود."
            fi
            resolve_bind_ip
            resolve_domain
            run_preflight
            info "این فقط بررسی بود؛ هیچ چیزی تغییر نکرد و کد مصرف نشد. برای نصب: sudo bash install-rmd-node.sh install --mode ${MODE} (اسم نود و کد پرسیده می‌شود)"
            ;;
        install)
            prompt_node_name
            cmd_install
            ;;
        join|update|restart|status|usage|logs|uninstall)
            if [ "${DRY_RUN}" = "1" ]; then
                die "--dry-run فقط برای preflight و install است."
            fi
            [ -n "${NAME}" ] || NAME="node1"
            case "${COMMAND}" in
                join) cmd_join ;;
                update) cmd_update ;;
                restart) cmd_restart ;;
                status) cmd_status ;;
                usage) cmd_usage ;;
                logs) cmd_logs ;;
                uninstall) cmd_uninstall ;;
            esac
            ;;
        list)
            cmd_list
            ;;
    esac
}

main "$@"
