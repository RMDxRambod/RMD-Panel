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
#   ۱) standalone (dedicated): یک نود روی یک IP جدا.
#   ۲) gateway: چند نود روی یک IP و پورت‌های مشترک 53/80/443. درگاه فقط
#      پورت (و پروسهٔ شنوندهٔ همان پورت‌ها) را شریک می‌کند؛ هر نود/مشتری
#      اتصال جدا دارد: آدرس پنل خودش، کد یک‌بارمصرف خودش، کلید/credential
#      خودش و پوشهٔ دادهٔ خودش در node.json زیر panels[].
# نصب نود تازه روی همان سرور/IP، اسم نود، آدرس پنل همان مشتری و کد همان
# مشتری را می‌پرسد و آن را به‌عنوان اتصال جدا به gateway موجود اضافه
# می‌کند؛ نود دوم هرگز به پنل مشتری اول وصل نمی‌شود.
#
# نصب مجدد (reinstall) برای خریداری است که نودش از قبل نصب و وصل شده و
# فایل‌ها/سرویسش خراب شده است: باینری و یونیت و فایل‌های نمونه از نو و
# سالم نصب می‌شوند، ولی هویت کامل حفظ می‌شود — instance_id، کلید و
# credential، اتصال به همان پنل(ها)، اسم نود، داده و مصرف و کاربران و
# IPهای ثبت‌شده. کد اتصال تازه لازم نیست، join یا ثبت تازه‌ای ساخته
# نمی‌شود و تأیید دوباره در پنل لازم نیست؛ پس زمان باقی‌مانده و حجم و
# مصرف خریدار (که سمت پنل‌اند) دست نمی‌خورد و دورهٔ تازه‌ای شروع
# نمی‌شود. دو حالت توکن دارد: پیش‌فرض
# همان توکن/credential قبلی نگه داشته می‌شود (بدون کد و تأیید تازه) و
# با --new-token صریح، برای هر اتصال تأییدشدهٔ نمونه از پنل خودش توکن
# تازه صادر می‌شود، توکن قبلی باطل می‌شود و نود با همان هویت
# (instance_id و اسم و اتصال‌ها) و همان کاربران/IPها/مصرف/حجم/انقضا و
# زمان باقی‌مانده به همان پنل وصل می‌شود؛ تأیید دوباره لازم نیست و
# دورهٔ تازه‌ای شروع نمی‌شود. صدور توکن جدید فقط بعد از سالم بالا
# آمدن نصب مجدد و با سرویس متوقف انجام می‌شود؛ اگر صدور وسط کار شکست
# بخورد، توکن قبلی و نود قبلی کامل برمی‌گردند (rollback) و کاربر قفل
# نمی‌شود. توکن خام هیچ‌جا چاپ نمی‌شود. بدون --name نمونهٔ نصب‌شده
# خودکار پیدا می‌شود و اگر چند
# نمونه هست انتخاب روشن داده می‌شود. قبل از تغییر از باینری/یونیت/
# کانفیگ/داده بکاپ گرفته می‌شود و اگر نود تازه بالا نیامد یا سلامت
# هویتی/هویت حفظ‌شده تأیید نشد، وضعیت قبلی خودکار برمی‌گردد.
#
# این نصب‌کننده برای سرور مشترک طراحی شده است: پنل‌های دیگر، Sanaei/3x-ui،
# Marzban، Docker، nginx و نودهای دیگر روی همان سرور می‌مانند و این اسکریپت
# به هیچ‌کدام دست نمی‌زند؛ هیچ سرویس دیگری stop/restart/kill نمی‌شود،
# فایروال flush نمی‌شود و جز قانون ورودی دقیق پورت‌های خود نود
# تغییری نمی‌کند، Docker prune و تغییر سراسری کرنل ندارد و کانفیگ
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
# فایروال: نصاب فقط ورودی دقیق پورت‌های خود نود را در فایروال همین
# سرور باز می‌کند (بدون flush و بدون تغییر سیاست): DNS ساده 53
# (UDP/TCP)، relay روی 80/443 و پورت‌های بازی فعال
# 5222/5223/2099/8393 و پلی‌استیشن 3478/3479/3480/8080 و DoT/DoH
# فعال (پیش‌فرض 853 و 8443). با
# --disable-extra-ports فقط 53/80/443 باز می‌شود. پورتی که سرویس
# دیگری گرفته باشد برای آن سرویس باز نمی‌شود و علتش گزارش می‌شود.
# فایروال ارائه‌دهنده (بیرون سرور) همچنان با خودتان است.
# راهنمای کامل: docs/RMD-NODE-INSTALLER-FA.md
# ==============================================================================

set -Eeuo pipefail
umask 077

# ------------------------------------------------------------------------------
# تنظیمات انتشار (ثابت؛ هیچ آرگومان یا متغیر محیطی منبع دانلود یا checksum
# را عوض نمی‌کند). {arch} با amd64 یا arm64 جایگزین می‌شود. این مقادیر باید
# هم‌زمان با نصب‌کنندهٔ پنل به‌روز شوند.
# ------------------------------------------------------------------------------
# RELEASE_TAG is pinned by the release workflow next to the
# checksums below (same sed step), so the binary is downloaded
# from the exact release this installer shipped in -- never
# from a moving "latest" that may have flipped to a newer
# release between fetching this installer and the binary.
# Empty in the source tree: fetch_binary then resolves the
# latest tag once per attempt and retries consistently.
RELEASE_TAG=""
RELEASE_URL="https://github.com/RMDxRambod/RMD-Panel/releases/latest/download/rmd-panel-linux-{arch}"
RELEASE_SHA256_AMD64="d821254b622d7a2894d4cd87f697f0e677164b092de1b5740b07e86148b0eb40"
RELEASE_SHA256_ARM64="f14f9bb0e29fc892058249f5e8fb02b00cd1a433262240175bd86244f23ff43a"
INSTALLER_VERSION="1.2.36"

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
# 3478/3479/3480/8080 پورت‌های TCP پلی‌استیشن‌اند (round 71):
# best-effort گرفته می‌شوند؛ اشغال بودنشان نصب را نمی‌خواباند
# ولی در preflight و گزارش سلامت degraded اعلام می‌شود.
CORE_PORTS="53 80 443"
EXTRA_PORTS="853 8443 5222 5223 2099 8393 3478 3479 3480 8080"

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
PANEL_URL_GIVEN=0
[ -n "${PANEL_URL}" ] && PANEL_URL_GIVEN=1
# اتصال‌های پنلِ نمونهٔ جاری (از node.json خوانده/در آن نوشته می‌شوند).
# هر ورودی یک نود/مشتری جداست؛ هیچ‌کدام پنل، کد یا کلید دیگری را نمی‌گیرد.
PANEL_NAMES=()
PANEL_URLS=()
PANEL_DATA_DIRS=()
PANEL_JOIN_FILES=()
TARGET_PANEL_NAME=""
NAME_GIVEN=0
INSTANCE_EXPLICIT=0
ADD_TO_GATEWAY=""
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
KEPT_DATA=0
CREATED_USER=0
TMP_BIN=""
IP_SOURCE=""
DOMAIN_SOURCE=""
INSTANCE_ID=""
CERT_READY=0
# Round 29: the honest firewall outcome of THIS run, filled by
# the ensure-firewall step and repeated in the final summary:
# opened | none | failed | fake | "" (never ran). Round 48:
# FW_RULES is the exact rule list the binary persisted
# (53/udp, 80/tcp, ...), FW_PORTS the DoT/DoH subset.
FW_OUTCOME=""
FW_PORTS=""
FW_RULES=""
JOIN_STATE="not-joined"
# reinstall: همان مسیر نصب درجا روی نمونهٔ موجود، با این تفاوت‌ها که
# نمونه خودکار پیدا می‌شود، هیچ کد/پنل تازه‌ای گرفته یا اتصال تازه‌ای
# ساخته نمی‌شود، از داده هم اسنپ‌شات rollback گرفته می‌شود و بعد از
# restart حفظ هویت (instance_id و اتصال‌ها و credentialها) صریحاً
# بررسی می‌شود؛ موفقیت فقط وقتی اعلام می‌شود که این بررسی پاس شود.
REINSTALL=0
REINSTALL_EXPECTED_INSTANCE_ID=""
REINSTALL_EXPECTED_PANELS=""
REINSTALL_DATA_SNAPSHOT_DIR=""
# --new-token فقط در reinstall: پیش‌فرض همان توکن قبلی می‌ماند؛ با این
# فلگ صریح برای هر اتصال تأییدشدهٔ نمونه از پنل خودش توکن تازه صادر و
# توکن قبلی باطل می‌شود (همان هویت و زمان باقی‌مانده). ROTATION_DONE
# یعنی توکن جدید سمت پنل نهایی شده و برگرداندن اسنپ‌شات داده (توکن
# قبلی) دیگر مجاز نیست، وگرنه نود قفل می‌شود.
NEW_TOKEN=0
NEW_TOKEN_GIVEN=0
# --new-token-panel <name>: صدور توکن جدید فقط برای همان اتصال (نصب
# مجدد از داخل پنل روی gateway مشترک؛ توکن مشتری‌های دیگر دست نمی‌خورد).
NEW_TOKEN_PANEL=""
ROTATION_DONE=0
ROTATION_UNVERIFIED=0
# Round 19: rotate killed by timeout/OOM/signal — the panel may
# already have committed, so the outcome is UNKNOWN, never a
# definite failure. Current data stays (snapshot restore could
# resurrect the revoked old token and lock the node out).
ROTATION_UNKNOWN=0
REINSTALL_ROTATION_STARTED=0
REINSTALL_KEEP_DATA_ON_ROLLBACK=0
HEALTH_STABLE="${RMD_NODE_HEALTH_STABLE:-5}"
case "${HEALTH_STABLE}" in *[!0-9]*|"") HEALTH_STABLE=5 ;; esac

info() { printf '%s\n' "$*"; }
ok()   { printf '✓ %s\n' "$*"; }
warn() { printf '⚠ %s\n' "$*" >&2; }
die()  { printf '✕ خطا: %s\n' "$*" >&2; exit 1; }
# enable_or_warn: a failed enable means the service runs now but
# will NOT come back after reboot — never swallow that silently.
enable_or_warn() {
    if ! systemctl enable "$1" >/dev/null 2>&1; then
        warn "فعال‌سازی خودکار سرویس $1 برای بوت ناموفق بود؛ سرویس الان ممکن است بالا بیاید ولی بعد از ری‌بوت بالا نمی‌آید. دستی اجرا کنید: systemctl enable $1"
    fi
}
die_conflict() {
    printf '✕ تعارض پورت — نصب قبل از هر تغییری متوقف شد.\n' >&2
    printf '%s\n' "${CONFLICT_REPORT}" >&2
    printf '%s\n' "هیچ سرویس دیگری متوقف یا دست‌کاری نشد و چیزی روی سرور تغییر نکرد." >&2
    case "${CONFLICT_REPORT}" in
        *rmd-panel*)
            printf '%s\n' "پنل روی همین سرور است: اگر کاربرها داخل همان پنل‌اند نود جدا لازم نیست و DNS کاربر همین IP سرور است. اگر نود برای پنل هاست می‌خواهید، اول بزنید: sudo bash install-rmd-panel.sh --with-node و بعد دوباره نصب نود را روی همین IP بزنید." >&2 ;;
    esac
    if [ "${REINSTALL:-0}" = "1" ]; then
        local _token_flag=""
        [ "${NEW_TOKEN:-0}" = "1" ] && _token_flag=" --new-token"
        printf '%s\n' "نصب مجدد انجام نشد و هویت و اتصال و زمان باقی‌ماندهٔ نود دست نخورد و هیچ توکنی صادر یا باطل نشد. سرویس اشغال‌کننده را خودتان جابه‌جا یا متوقف کنید و دوباره بزنید: sudo bash install-rmd-node.sh reinstall --yes${_token_flag} — اگر فقط پورت‌های اضافه (853/8443/5222/5223/2099/8393) اشغال‌اند، با --disable-extra-ports نصب مجدد کنید تا فقط 53/80/443 گرفته شود." >&2
    else
        printf '%s\n' "کد یک‌بارمصرف مصرف نشد. راه‌حل: برای نود مستقل یک IP آزاد دیگر با --ip بدهید، یا روی همین IP نود تازه را با install و اسم و آدرس پنل و کد همان مشتری به‌عنوان اتصال جدا به gateway موجود اضافه کنید، یا سرویس اشغال‌کننده را خودتان جابه‌جا کنید." >&2
    fi
    exit 2
}

cleanup() {
    [ -n "${TMP_BIN}" ] && [ -f "${TMP_BIN}" ] && rm -f "${TMP_BIN}"
    [ -n "${LISTENERS_FILE}" ] && [ -f "${LISTENERS_FILE}" ] && rm -f "${LISTENERS_FILE}"
    return 0
}
trap cleanup EXIT

# Transaction rollback: once a mutating operation arms TXN_ROLLBACK_FN,
# an interrupt (INT/TERM) or unexpected error runs that operation's
# rollback instead of leaving a half-installed instance / half-added
# connection behind. Explicit failure branches roll back themselves
# and disarm; the guard makes a second run a no-op.
TXN_ROLLBACK_FN=""
TXN_ROLLBACK_RUNNING=0
TXN_BACKUP_DIR=""
TXN_WAS_ACTIVE=0
arm_txn() { TXN_ROLLBACK_FN="$1"; }
disarm_txn() { TXN_ROLLBACK_FN=""; }
run_txn_rollback() {
    [ -n "${TXN_ROLLBACK_FN}" ] || return 0
    [ "${TXN_ROLLBACK_RUNNING}" = "1" ] && return 0
    [ "${BASHPID:-$$}" = "$$" ] || return 0
    TXN_ROLLBACK_RUNNING=1
    local fn="${TXN_ROLLBACK_FN}"
    TXN_ROLLBACK_FN=""
    warn "عملیات قطع شد؛ برگشت خودکار به وضعیت قبل از عملیات…"
    "${fn}" || true
    TXN_ROLLBACK_RUNNING=0
}
on_txn_signal() {
    local rc="$1"
    trap - INT TERM ERR
    run_txn_rollback
    exit "${rc}"
}
trap 'on_txn_signal 130' INT
trap 'on_txn_signal 143' TERM

# خروج خاموش ممنوع: هر دستور پیش‌بینی‌نشده‌ای که با set -e نصب را متوقف
# کند، باید با پیام فارسی روشن تمام شود تا نصاب بداند نصب کامل نشده است.
on_unexpected_error() {
    local rc=$?
    trap - ERR INT TERM
    run_txn_rollback
    printf '✕ خطا: نصب‌کنندهٔ نود در مرحله‌ای پیش‌بینی‌نشده متوقف شد (کد خروج %s، خط %s). نصب کامل نشده است؛ خروجی همین دستور را نگه دارید و دوباره با همان دستور اجرا کنید. اگر باز هم همین‌جا متوقف شد، این پیام و چند خط قبلش را برای پشتیبانی بفرستید.\n' \
        "${rc}" "${BASH_LINENO[0]:-نامشخص}" >&2
    exit "${rc}"
}
trap on_unexpected_error ERR

usage() {
    cat <<'EOF'
RMD NODE — نصب ایزولهٔ نود روی سرور مشترک (اوبونتو/دبیان، با دسترسی root)

هر نود اتصال جدا دارد: اسم نود، آدرس پنل همان مشتری و کد یک‌بارمصرف
همان مشتری پرسیده می‌شود؛ کلید/credential و دادهٔ هر اتصال هم جداست.
IP خودکار تشخیص داده می‌شود، دامنه اختیاری است و نود outbound وصل
می‌شود. خروجی نصب یعنی «منتظر تأیید مدیر در پنل همان مشتری»؛ تا تأیید،
سرویس کاربر نهایی آن نود روی 53/80/443 فعال نیست.

کنار پنل‌های دیگر و Sanaei/3x-ui و نودهای دیگر هیچ سرویس دیگری
stop/restart/kill نمی‌شود و فایروال/Docker/کرنل/کانفیگ دیگران دست
نمی‌خورد. preflight و --dry-run فقط‌خواندنی‌اند؛ تعارض پورت قبل از هر
تغییری و قبل از مصرف کد متوقف می‌کند.

دو حالت نصب:
  standalone   یک نود روی IP جدا؛ DNS 53، HTTP 80، HTTPS/SNI 443 روی
               همان IP دقیق.
  gateway      چند نود روی یک IP؛ درگاه فقط پورت‌های مشترک 53/80/443
               را شریک می‌کند. هر نود پنل، کد، کلید/credential و دادهٔ
               جدا دارد و در پنل خودش تأیید می‌شود.

نصب نود تازه روی همان سرور (اسم، آدرس پنل و کد همان مشتری پرسیده می‌شود
و به‌عنوان اتصال جدا به gateway موجود اضافه می‌شود؛ به پنل مشتری اول
نمی‌رود):
  sudo bash install-rmd-node.sh install
  sudo bash install-rmd-node.sh install --gateway <نام-gateway> --name <نام-نود>

نصب مجدد نود نصب‌شده (فایل یا سرویس نود خراب شده ولی خرید/اتصالش سر
جایش است): باینری و سرویس و فایل‌ها از نو و سالم نصب می‌شوند، ولی
هویت نود، اتصال به همان پنل(ها)، کاربران، مصرف و زمان باقی‌مانده دست
نمی‌خورد؛ کد اتصال تازه لازم نیست، ثبت یا تأیید تازه‌ای در پنل ساخته
نمی‌شود و دورهٔ تازه‌ای شروع نمی‌شود. دو حالت توکن:
  پیش‌فرض (همان توکن قبلی، بدون کد و تأیید تازه):
  curl -fsSL https://github.com/RMDxRambod/RMD-Panel/releases/latest/download/install-rmd-node.sh | sudo bash -s -- reinstall --name <نام-نود> --yes
  با توکن جدید (توکن قبلی باطل می‌شود، همان هویت و زمان باقی‌مانده،
  تأیید دوباره لازم نیست):
  curl -fsSL https://github.com/RMDxRambod/RMD-Panel/releases/latest/download/install-rmd-node.sh | sudo bash -s -- reinstall --name <نام-نود> --yes --new-token
  sudo bash install-rmd-node.sh reinstall
در اجرای تعاملی reinstall اول دو گزینه می‌آید: ۱) نصب مجدد با همان
توکن قبلی ۲) نصب مجدد با توکن جدید؛ شمارهٔ گزینه را وارد کنید.
بدون --name نمونهٔ نصب‌شده خودکار پیدا می‌شود؛ اگر چند نمونه روی سرور
هست، لیست و انتخاب روشن داده می‌شود و همهٔ اتصال‌های نمونهٔ انتخاب‌شده
حفظ می‌شوند (در حالت توکن جدید، توکن همهٔ اتصال‌های تأییدشدهٔ نمونه
عوض می‌شود؛ اتصال وصل‌نشده/منتظر تأیید دست نمی‌خورد). قبل از تغییر
بکاپ گرفته می‌شود و اگر نود تازه بالا نیامد یا صدور توکن جدید شکست
خورد، توکن قبلی و وضعیت قبلی خودکار برمی‌گردد و کاربر قفل نمی‌شود.

استفادهٔ کامل:
  sudo bash install-rmd-node.sh preflight [--name <نام>] [--mode standalone|gateway] [--ip <IP>]
  sudo bash install-rmd-node.sh install [--mode standalone|gateway] [--gateway <نام-gateway>]
                                        [--name <نام>] [--ip <IP>]
                                        [--panel-url <آدرس-پنل-همین-مشتری>]
                                        [--domain <دامنه>|--no-domain]
                                        [--join-code-file <فایل>] [--dry-run]
  sudo bash install-rmd-node.sh join --name <نام>
                        اتصالِ ساخته‌شدهٔ بدون کد را با کد خودش وصل می‌کند؛
                        اگر پنلش ثبت نشده باشد آدرس پنل همان مشتری هم
                        پرسیده می‌شود.
  sudo bash install-rmd-node.sh reinstall [--name <نام>] [--yes] [--new-token] [--dry-run]
                        نصب مجدد همان نود نصب‌شده با حفظ هویت و اتصال‌ها
                        و مصرف و زمان باقی‌مانده؛ کد تازه و تأیید دوباره
                        لازم نیست. پیش‌فرض همان توکن قبلی می‌ماند؛ با
                        --new-token توکن تازه صادر و توکن قبلی باطل
                        می‌شود. --name می‌تواند اسم نود/اتصال باشد؛
                        بدون آن نمونه خودکار پیدا می‌شود.
                        فرم آماده پشت دکمهٔ ربات فروشنده (خریدار فقط
                        دکمه می‌زند؛ ربات روی سرور نود اجرا می‌کند،
                        کاملاً غیرتعاملی و بدون stdin/tty) — همان توکن قبلی:
  curl -fsSL https://github.com/RMDxRambod/RMD-Panel/releases/latest/download/install-rmd-node.sh | sudo bash -s -- reinstall --name <نام-نود> --yes
                        و با توکن جدید:
  curl -fsSL https://github.com/RMDxRambod/RMD-Panel/releases/latest/download/install-rmd-node.sh | sudo bash -s -- reinstall --name <نام-نود> --yes --new-token
  sudo bash install-rmd-node.sh update [--name <نام>]  (آپدیت پنل خودکار اعمال می‌شود؛ این برای دستی است)
  sudo bash install-rmd-node.sh restart [--name <نام>]
  sudo bash install-rmd-node.sh status --name <نام> [--gateway <نام-gateway>]
  sudo bash install-rmd-node.sh usage
                        لیست شماره‌دار نودها می‌آید؛ شمارهٔ نود را انتخاب
                        می‌کنید و فقط اسم نود، آنلاین/آفلاین و مصرف
                        امروز/این ماه/کل همان نود نشان داده می‌شود
                        (بدون آی‌پی یا نام کاربر و بدون نوشتن اسم در دستور)
  sudo bash install-rmd-node.sh logs --name <نام> [--gateway <نام-gateway>] [--lines <عدد>]
  sudo bash install-rmd-node.sh uninstall --name <نام> [--gateway <نام-gateway>|--instance] [--keep-data] [--purge] [--yes]
                        با --gateway فقط همان اتصال حذف می‌شود و بقیهٔ
                        نودها و gateway دست‌نخورده می‌مانند؛ با --instance
                        کل نمونهٔ هم‌نام حذف می‌شود (وقتی اسم نمونه و اسم
                        اتصال روی gateway دیگری یکی است، بدون یکی از این
                        دو دستور مبهم رد می‌شود).
  sudo bash install-rmd-node.sh list

گزینه‌ها:
  --name <نام>          نام نود/نمونه (پیش‌فرض node1؛ حروف کوچک، عدد، خط تیره)
  --gateway <نام>       در install: افزودن اتصال جدا به این gateway؛ در
                        status/logs/uninstall: انتخاب همان اتصال
  --instance            در reinstall/uninstall: اسم --name حتماً نمونه است،
                        نه اتصال روی gateway دیگر
  --mode <حالت>         standalone/dedicated یا gateway؛ روی IPای که از
                        قبل gateway دارد، install بدون standalone نود
                        تازه را اتصال جدا به همان gateway می‌کند
  --join-code-file <فایل>
                        فایل حاوی کد یک‌بارمصرف همین مشتری (به‌جای پرسش
                        مخفی)؛ کد در آرگومان خط فرمان داده نمی‌شود تا در
                        history/ps نماند
  --ip <IP>             فقط برای انتخاب دستی IP آزادِ نود مستقل بعدی؛ در
                        حالت معمول IP خودکار تشخیص داده می‌شود
  --public-ip <IP>      فقط پشت NAT، اگر IP عمومی با IP bind فرق دارد؛
                        روی روتر/NAT باید 53 (UDP/TCP) و 80/443 و
                        853/8443 و پورت‌های بازی 5222/5223/2099/8393 و
                        پلی‌استیشن 3478/3479/3480/8080 فوروارد شوند (با --disable-extra-ports فقط
                        53/80/443)
  --panel-url <آدرس>    آدرس پنل همین مشتری (همان که در صفحهٔ کد اتصال
                        پنل او نوشته شده، مثل https://panel-a.example.com)؛
                        یا RMD_PANEL_URL؛ اگر ندهید پرسیده می‌شود و از
                        پنل مشتری قبلی برداشته نمی‌شود
  --domain <دامنه>      دامنهٔ اختیاری؛ اگر ندهید از hostname معتبر تشخیص
                        داده می‌شود و اگر نبود، نود بدون دامنه بالا می‌آید
  --no-domain           دامنهٔ تشخیص‌داده‌شده استفاده نشود
  --dry-run             فقط preflight (در install و reinstall)؛ هیچ
                        فایل/سرویسی تغییر نمی‌کند و کد پرسیده/مصرف نمی‌شود
  --memory-max <سقف>    سقف RAM نمونه، مثل 768M یا 1G (پیش‌فرض 768M، حداقل 256M)
  --cpu-quota <درصد>    سقف CPU نمونه، مثل 100% (پیش‌فرض 100%، حداقل 25%)
  --disable-extra-ports فقط 53/80/443؛ پورت‌های 853/8443/5222/5223/2099/8393/3478/3479/3480/8080
                        گرفته نمی‌شوند
  --keep-data           در uninstall دادهٔ همان نود/نمونه بماند و نصب
                        دوباره با همان نام ممکن باشد (کد/credential
                        اتصال حذف‌شده پاک می‌شود)
  --purge               در uninstall نمونه، کاربر سیستمی نمونه هم حذف شود
  --new-token           فقط در reinstall: برای هر اتصال تأییدشدهٔ
                        نمونه از پنل خودش توکن تازه صادر و توکن قبلی
                        باطل شود (همان هویت، کاربران، مصرف و زمان
                        باقی‌مانده؛ تأیید دوباره لازم نیست). بدون آن
                        همان توکن قبلی نگه داشته می‌شود. اگر صدور
                        توکن جدید شکست بخورد، توکن قبلی و نود قبلی
                        کامل برمی‌گردند و کد خروج غیرصفر است.
  --new-token-panel <نام>
                        فقط همراه reinstall --new-token: توکن جدید
                        فقط برای همان اتصال صادر شود (نصب مجدد از
                        داخل پنل روی gateway مشترک)؛ توکن اتصال‌های
                        دیگر دست نمی‌خورد.
  --yes                 کاملاً غیرتعاملی: هیچ پرسش/تأییدی خوانده
                        نمی‌شود (برای اجرای ربات روی سرور نود)؛ اگر
                        ورودی لازم باشد خطای روشن با کد خروج غیرصفر
                        داده می‌شود، نه انتظار ورودی
  --lines <عدد>         تعداد خط لاگ (پیش‌فرض 80)
  -h, --help            همین راهنما

کد از پرسش مخفی، RMD_NODE_JOIN_CODE یا --join-code-file گرفته می‌شود
(RMD_NODE_JOIN_TOKEN نام قدیمی و سازگار است)، فقط در join-code_file
همان اتصال (0600) می‌نشیند، بعد از اتصال پاک می‌شود و هیچ‌جا چاپ
نمی‌شود. در فایروال همین سرور فقط ورودی TCP پورت‌های DoT/DoH فعال
(پیش‌فرض 853 و 8443) باز می‌شود و اگر خاموش باشند قانونی دست
نمی‌خورد؛ 53 (UDP/TCP) و 80 و 443 را فقط روی IP نود خودتان باز کنید. اجرای دوبارهٔ install با همان نام، آپدیت درجا و
امن است و اتصال‌های دیگر را حفظ می‌کند؛ برای تعمیر نود نصب‌شده بدون
کد و بدون دست‌خوردن زمان باقی‌مانده، reinstall همان کار را با پیدا
کردن خودکار نمونه و بررسی صریح حفظ هویت انجام می‌دهد.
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

# instance_id lands in node.json and the manifest verbatim
# (round 13): only a plain token may pass, so a tampered
# manifest cannot inject JSON or break the identity record.
valid_instance_id() {
    case "$1" in ""|*[!A-Za-z0-9._-]*) return 1 ;; esac
    [ "${#1}" -le 128 ]
}

# json_escape <value>: escape a string for a JSON string
# literal (backslash, quote, control characters). Every
# manifest/config-derived value written into node.json goes
# through here in addition to its own validation.
json_escape() {
    local v="$1"
    v="${v//\\/\\\\}"
    v="${v//\"/\\\"}"
    v="${v//$'\n'/\\n}"
    v="${v//$'\r'/\\r}"
    v="${v//$'\t'/\\t}"
    printf '%s' "${v}"
}

# validate_identity_fields: BIND_IP/PUBLIC_IP/DOMAIN/
# INSTANCE_ID globals (from CLI or manifest) must be plain
# values before they reach node.json, the manifest or the
# certificate SAN (round 13). A tampered manifest field used
# to flow unescaped into JSON and into openssl -addext.
validate_identity_fields() {
    valid_ipv4 "${BIND_IP:-}" \
        || die "IP نمونه معتبر نیست (manifest یا ورودی خراب است)؛ چیزی تغییر نکرد. IP درست را با --ip بدهید یا manifest را اصلاح کنید."
    if [ -n "${PUBLIC_IP:-}" ]; then
        valid_ipv4 "${PUBLIC_IP}" \
            || die "IP عمومی نمونه معتبر نیست (manifest یا ورودی خراب است)؛ چیزی تغییر نکرد."
    fi
    if [ -n "${DOMAIN:-}" ]; then
        valid_domain "${DOMAIN}" \
            || die "دامنهٔ نمونه معتبر نیست (manifest یا ورودی خراب است)؛ چیزی تغییر نکرد."
    fi
    if [ -n "${INSTANCE_ID:-}" ]; then
        valid_instance_id "${INSTANCE_ID}" \
            || die "instance_id نمونه معتبر نیست (manifest خراب است)؛ چیزی تغییر نکرد."
    fi
}

# The instance tree's shape (round 13): the instance root and
# bin/ are ROOT-owned and not writable by the instance user.
# The root used to belong to the daemon user, so the daemon
# could rename the root-owned bin/ aside and plant its own
# binary where root health/usage/CLI checks then executed
# it. Only data/certs/logs/run belong to the instance user.
# Any symlink in the fixed tree is refused before root
# mkdir/chmod/chown/cp follows it outside the instance.
assert_instance_tree_safe() {
    local d
    for d in "${INST_DIR}" "${INST_DIR}/bin" "${INST_DIR}/data" \
             "${INST_DIR}/certs" "${INST_DIR}/logs" "${INST_DIR}/run" \
             "${INST_DIR}/backups" "${INST_DIR}/data/panels"; do
        if [ -L "${d}" ]; then
            die "مسیر نمونه symlink است و استفاده نمی‌شود: ${d#${ROOT}} — آن را دستی بررسی و حذف کنید و دوباره اجرا کنید؛ چیزی تغییر نکرد."
        fi
        if [ -e "${d}" ] && [ ! -d "${d}" ]; then
            die "مسیر نمونه پوشه نیست: ${d#${ROOT}} — آن را دستی بررسی کنید؛ چیزی تغییر نکرد."
        fi
    done
}

ensure_instance_dirs() {
    assert_instance_tree_safe
    mkdir -p "${INST_DIR}/bin" "${INST_DIR}/data" "${INST_DIR}/certs" \
        "${INST_DIR}/logs" "${INST_DIR}/run"
    ensure_backups_dir
    assert_instance_tree_safe
    # Root-owned, world-traversable root + bin: the daemon can
    # read node.json/manifest and execute bin/rmd-node, but
    # cannot rename bin/, replace node.json or plant files
    # beside them. Writable state lives in the user dirs.
    chmod 0751 "${INST_DIR}"
    chmod 0755 "${INST_DIR}/bin"
    chmod g-s "${INST_DIR}/bin" 2>/dev/null || true
    chmod 0700 "${INST_DIR}/data" "${INST_DIR}/certs" \
        "${INST_DIR}/run" "${INST_DIR}/backups"
    chmod 0750 "${INST_DIR}/logs"
    chown root:root "${INST_DIR}" "${INST_DIR}/bin" \
        "${INST_DIR}/backups" 2>/dev/null || true
    chown "${INST_USER}:${INST_USER}" "${INST_DIR}/data" \
        "${INST_DIR}/certs" "${INST_DIR}/logs" "${INST_DIR}/run" \
        2>/dev/null || true
    if [ "${FAKE_ROOT}" != "1" ]; then
        # Prove the fix landed: a chown that silently failed
        # (odd filesystem) must not leave a daemon-writable
        # instance root behind a success message.
        local owner
        owner="$(stat -c %u "${INST_DIR}" 2>/dev/null || echo x)"
        [ "${owner}" = "0" ] \
            || die "مالکیت پوشهٔ نمونه به root منتقل نشد؛ نصب متوقف شد تا باینری نمونه قابل جایگزینی توسط دیمن نماند."
        owner="$(stat -c %u "${INST_DIR}/bin" 2>/dev/null || echo x)"
        [ "${owner}" = "0" ] \
            || die "مالکیت پوشهٔ bin نمونه root نیست؛ نصب متوقف شد."
    fi
}

# verify_instance_binary: the installed binary may be
# executed by root only when the whole path is proven
# root-owned (instance root, bin/, the file itself, no
# symlinks, not group/other-writable) and, when the root
# checksum record exists, the bytes match it (round 13).
verify_instance_binary() {
    local bin="${INST_DIR}/bin/rmd-node" d owner mode
    [ -f "${bin}" ] && [ ! -L "${bin}" ] && [ -x "${bin}" ] || return 1
    for d in "${INST_DIR}" "${INST_DIR}/bin"; do
        [ -d "${d}" ] && [ ! -L "${d}" ] || return 1
    done
    if [ "${FAKE_ROOT}" != "1" ]; then
        for d in "${INST_DIR}" "${INST_DIR}/bin" "${bin}"; do
            owner="$(stat -c %u "${d}" 2>/dev/null || echo x)"
            [ "${owner}" = "0" ] || return 1
            mode="$(stat -c %a "${d}" 2>/dev/null || echo 777)"
            case "${mode}" in *[2367][2367]) return 1 ;; esac
        done
    fi
    if [ -f "${INST_ETC}/binary.sha256" ] \
        && [ ! -L "${INST_ETC}/binary.sha256" ]; then
        local want pending got
        want="$(sed -n '1p' "${INST_ETC}/binary.sha256" | tr -d '[:space:]')"
        # Round 14: line 2 "pending:<sha>" is the staged
        # binary an interrupted swap may have installed;
        # either checksum is the proven root-owned binary.
        pending="$(sed -n '2p' "${INST_ETC}/binary.sha256" | tr -d '[:space:]')"
        case "${pending}" in
            pending:*) pending="${pending#pending:}" ;;
            "") : ;;
            *) return 1 ;;
        esac
        case "${want}" in *[!0-9a-f]*|"") return 1 ;; esac
        [ "${#want}" -eq 64 ] || return 1
        if [ -n "${pending}" ]; then
            case "${pending}" in *[!0-9a-f]*) return 1 ;; esac
            [ "${#pending}" -eq 64 ] || return 1
        fi
        got="$(sha256sum "${bin}" | awk '{print $1}')"
        [ "${got}" = "${want}" ] || [ "${got}" = "${pending}" ] || return 1
    fi
    return 0
}

# run_instance_binary <args...>: run the instance binary
# WITHOUT root privileges when possible (health/usage/CLI
# tag reads never need root); fall back to a verified
# root-owned binary only when runuser is unavailable.
run_instance_binary() {
    run_instance_binary_timeout 10 "$@"
}
# run_instance_binary_timeout <seconds> <args...>: same, with a
# longer budget for network work (credential rotation talks to
# every panel of the instance).
run_instance_binary_timeout() {
    local limit="$1"; shift
    local bin="${INST_DIR}/bin/rmd-node"
    [ -x "${bin}" ] && [ ! -L "${bin}" ] || return 1
    if [ "${FAKE_ROOT}" = "1" ]; then
        timeout "${limit}" "${bin}" "$@"
        return $?
    fi
    if command -v runuser >/dev/null 2>&1 \
        && id "${INST_USER}" >/dev/null 2>&1; then
        runuser -u "${INST_USER}" -- timeout "${limit}" "${bin}" "$@"
        return $?
    fi
    verify_instance_binary || return 1
    timeout "${limit}" "${bin}" "$@"
}

# مسیرهای یک نمونه (با پیشوند fake root برای تست؛ محتوای unit همیشه مسیر
# واقعی را دارد چون روی سرور واقعی ROOT خالی است).
instance_paths() { # instance_paths <name>
    # Round 13: the name becomes filesystem paths, a unit
    # name and a username -- refuse anything valid_name
    # rejects, whoever the caller got it from (manifest,
    # scan, CLI).
    valid_name "$1" || die "نام نمونه معتبر نیست: $1"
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
    # نشان uninstall --keep-data: سرویس/manifest رفته ولی پوشه و دادهٔ
    # همین نمونه مانده است؛ نصب دوباره با همان نام از همین نشان شناخته
    # می‌شود (نه فایل خارجی) و فیلدهای نمونه از آن خوانده می‌شود.
    INST_KEEP_DATA_FILE="${INST_DIR}/.rmd-node-keep-data"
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

# ------------------------------------------------------------------------------
# اتصال‌های پنل (panels[]): هر ورودی یک نود/مشتری جداست با panel_url،
# data_dir و join_code_file خودش. gateway فقط پورت‌های مشترک را شریک
# می‌کند؛ پنل، کد و کلید/credential هیچ اتصالی از اتصال دیگر برداشته
# نمی‌شود.
# ------------------------------------------------------------------------------
reset_panels() {
    PANEL_NAMES=(); PANEL_URLS=(); PANEL_DATA_DIRS=(); PANEL_JOIN_FILES=()
}

panel_canonical_data_dir() { # <node-name> -> مسیر واقعی در کانفیگ
    printf '%s/data/panels/%s' "${INST_DIR_REAL}" "$1"
}


# آدرس پنل فقط origin است (scheme://host:port): مسیر اضافه — مثل مسیر
# مخفی ادمین و /ui که از مرورگر کپی می‌شود — حذف می‌شود، وگرنه join به
# .../<مسیر-مخفی>/ui/api/node/join می‌رود و 404 می‌گیرد. مسیر مخفی هم
# نباید در status یا هیچ خروجی دیگری چاپ شود.
normalize_panel_url() { # <url> -> origin روی stdout
    local u="$1" scheme rest hostport
    u="$(printf '%s' "${u}" | tr -d '[:space:]')"
    case "${u}" in
        *://*) scheme="${u%%://*}"; rest="${u#*://}" ;;
        *) printf '%s' "${u}"; return 0 ;;
    esac
    hostport="${rest%%/*}"
    hostport="${hostport%%\?*}"
    hostport="${hostport%%#*}"
    printf '%s://%s' "${scheme}" "${hostport}"
}

add_panel_entry() { # add_panel_entry <name> <panel_url> [data_dir] [join_code_file]
    local pname="$1" purl="$2" pdata="${3:-}" pjoin="${4:-}"
    purl="$(normalize_panel_url "${purl}")"
    [ -n "${pdata}" ] || pdata="$(panel_canonical_data_dir "${pname}")"
    [ -n "${pjoin}" ] || pjoin="${pdata}/join-code"
    PANEL_NAMES+=("${pname}")
    PANEL_URLS+=("${purl}")
    PANEL_DATA_DIRS+=("${pdata}")
    PANEL_JOIN_FILES+=("${pjoin}")
}

panel_index() { # panel_index <name> -> چاپ اندیس؛ نبود یعنی خطا
    local i
    for i in "${!PANEL_NAMES[@]}"; do
        if [ "${PANEL_NAMES[$i]}" = "$1" ]; then
            printf '%s' "${i}"; return 0
        fi
    done
    return 1
}

panel_url_of() { # panel_url_of <name>
    local idx
    idx="$(panel_index "$1")" || return 1
    printf '%s' "${PANEL_URLS[$idx]}"
}

# مسیر فایل‌سیستم یک مسیر کانفیگ (با پیشوند fake root در تست).
config_fs_path() { # config_fs_path <real-path>
    case "$1" in
        /*) printf '%s%s' "${ROOT}" "$1" ;;
        *)  printf '%s/%s' "${INST_DIR}" "$1" ;;
    esac
}

# Containment (round 9): data_dir/join_code_file from node.json
# must stay inside this instance (/opt/rmd-node-<name>). They
# used to be arbitrary: the root installer mkdir/chmod/chown/
# wrote the join code and scrubbed/rm -rf'd backups under
# whatever path a copied/tampered config named, and the agent
# put one customer's identity/credential/tenants there.
normalize_config_path() { # <path> -> lexical absolute path
    # Split on / by parameter expansion only (round 11): the
    # old unquoted ${path} word-split on spaces and glob-
    # expanded, so a custom data_dir with a space or * was
    # mangled before it ever reached the helper/unit writers.
    local path="$1" part out=""
    case "${path}" in
        /*) : ;;
        *) path="${INST_DIR_REAL}/${path}" ;;
    esac
    while [ -n "${path}" ]; do
        case "${path}" in
            */*) part="${path%%/*}"; path="${path#*/}" ;;
            *) part="${path}"; path="" ;;
        esac
        case "${part}" in
            ""|.) : ;;
            ..) out="${out%/*}" ;;
            *) out="${out}/${part}" ;;
        esac
    done
    printf '%s' "${out:-/}"
}
# systemd_escape_path <path>: one systemd unit value. % is
# the specifier introducer (%% = literal). Whitespace must be
# C-escaped (\x20), NOT double-quoted (round 12): quoting is
# only honoured in command lines (ExecStart); in PathExists=/
# PathChanged=/ReadWritePaths=/WorkingDirectory= systemd took
# the quotes literally, reported "path is not absolute,
# ignoring" and the staged-update watcher died on any custom
# data_dir containing a space (verified with systemd-analyze
# verify: quoted PathExists is refused, \x20 is accepted and
# decodes to the space). Backslash/quote/control characters
# are rejected earlier for config paths; escape them anyway
# so this helper is safe for any value.
systemd_escape_path() {
    local v="$1"
    v="${v//\\/\\\\}"
    v="${v//%/%%}"
    v="${v// /\\x20}"
    v="${v//$'\t'/\\x09}"
    v="${v//\"/\\x22}"
    printf '%s' "${v}"
}
# replace_placeholder <file> <placeholder> <value>: literal
# replacement via awk index/substr -- no sed (replacement
# metacharacters & | \) and no python3 (round 11: a node
# install on a host without python3 died in write_update_units).
replace_placeholder() {
    RMD_PLACEHOLDER="$2" RMD_REPLACEMENT="$3" awk '
        BEGIN { ph = ENVIRON["RMD_PLACEHOLDER"]; rep = ENVIRON["RMD_REPLACEMENT"] }
        {
            line = $0; out = ""
            while ((i = index(line, ph)) > 0) {
                out = out substr(line, 1, i - 1) rep
                line = substr(line, i + length(ph))
            }
            print out line
        }' "$1" > "$1.repl" && mv -f "$1.repl" "$1"
}
# replace_placeholders <file> <ph1> <val1> [<ph2> <val2> ...]:
# ONE left-to-right pass over the original text (round 12).
# Sequential replace_placeholder calls rescanned text an
# earlier substitution had just inserted: a custom data_dir
# containing __DIR__/__NAME__/... had its META path rewritten
# by the later substitutions and the helper watched/applied
# a path that does not exist. Here a replacement is emitted
# verbatim and never rescanned, whatever it contains.
replace_placeholders() {
    local file="$1"; shift
    local -a envs=()
    local n=0
    while [ "$#" -ge 2 ]; do
        n=$((n + 1))
        envs+=("RMD_PH_${n}=$1" "RMD_REP_${n}=$2")
        shift 2
    done
    env "RMD_PH_COUNT=${n}" "${envs[@]}" awk '
        BEGIN {
            count = ENVIRON["RMD_PH_COUNT"] + 0
            for (k = 1; k <= count; k++) {
                ph[k] = ENVIRON["RMD_PH_" k]
                rep[k] = ENVIRON["RMD_REP_" k]
            }
        }
        {
            line = $0; out = ""; i = 1; len = length(line)
            while (i <= len) {
                matched = 0
                for (k = 1; k <= count; k++) {
                    if (substr(line, i, length(ph[k])) == ph[k]) {
                        out = out rep[k]
                        i += length(ph[k])
                        matched = 1
                        break
                    }
                }
                if (!matched) {
                    out = out substr(line, i, 1)
                    i++
                }
            }
            print out
        }' "${file}" > "${file}.repl" && mv -f "${file}.repl" "${file}"
}
# json_split <file>: split JSON into one structural token per
# line (the shape the config/status readers below consume),
# splitting ONLY on , [ ] { } outside strings (round 12).
# The old sed split on those bytes everywhere, so a custom
# data_dir/join_code_file/panel_url containing a comma or
# brace was silently truncated at that byte and the installer
# then created/watched/deleted the truncated path. String
# contents (including \" escapes) pass through verbatim.
json_split() {
    awk '
        BEGIN { in_str = 0; esc = 0 }
        {
            line = $0; out = ""
            for (i = 1; i <= length(line); i++) {
                c = substr(line, i, 1)
                if (in_str) {
                    out = out c
                    if (esc) esc = 0
                    else if (c == "\\") esc = 1
                    else if (c == "\"") in_str = 0
                    continue
                }
                if (c == "\"") { in_str = 1; out = out c; continue }
                if (c == ",") { out = out "\n"; continue }
                if (c == "[" || c == "{") { out = out c "\n"; continue }
                if (c == "]" || c == "}") { out = out "\n" c "\n"; continue }
                out = out c
            }
            print out
        }' "$1"
}
config_path_contained() { # <path>
    local normalized
    normalized="$(normalize_config_path "$1")"
    case "${normalized}" in
        "${INST_DIR_REAL}/"*) : ;;
        *) return 1 ;;
    esac
    # No existing symlink component inside the instance may
    # redirect the rest outside it.
    local rel="${normalized#"${INST_DIR_REAL}"/}" prefix="${INST_DIR}" part
    while [ -n "${rel}" ]; do
        case "${rel}" in
            */*) part="${rel%%/*}"; rel="${rel#*/}" ;;
            *) part="${rel}"; rel="" ;;
        esac
        prefix="${prefix}/${part}"
        [ -L "${prefix}" ] && return 1
        [ -e "${prefix}" ] || break
    done
    return 0
}
require_contained_config_path() { # <field> <path>
    # Quote/backslash/control characters cannot be represented
    # safely in node.json + the systemd units + the root
    # helper at once; everything else ($(), spaces, &, |, %)
    # is escaped at each writer (round 11).
    case "$2" in
        *'"'*|*'\'*)
            die "کانفیگ ${INST_DIR_REAL}/node.json خراب است: $1 ($2) نویسهٔ غیرمجاز دارد؛ چیزی تغییر نکرد." ;;
    esac
    if [[ "$2" =~ [[:cntrl:]] ]]; then
        die "کانفیگ ${INST_DIR_REAL}/node.json خراب است: $1 نویسهٔ کنترلی دارد؛ چیزی تغییر نکرد."
    fi
    config_path_contained "$2" \
        || die "کانفیگ ${INST_DIR_REAL}/node.json خراب است: $1 ($2) بیرون پوشهٔ همین نمونه است یا از symlink می‌گذرد؛ چیزی تغییر نکرد. مسیر را داخل ${INST_DIR_REAL} برگردانید."
}

# Reserved instance infrastructure (round 16): containment alone
# let data_dir/join_code_file sit ON the instance machinery --
# data_dir=certs (root chmod/chown/scrub over node.key),
# data_dir=backups|bin (connection delete moved the backups or
# the binary to trash), join_code_file=certs/node.key (the join
# code overwrote, then deleted, the node key). The Go config
# loader enforces the same rules; the root installer must refuse
# before it mkdir/writes/deletes anything.
config_path_reserved() { # <normalized> <dir|file> [allow-dir...]
    local normalized="$1" kind="$2"; shift 2
    local reserved allow
    [ "${normalized}" = "${INST_DIR_REAL}" ] && return 0
    for reserved in bin certs backups logs run nodes; do
        for allow in "$@"; do
            [ "${reserved}" = "${allow}" ] && continue 2
        done
        if [ "${kind}" = "dir" ]; then
            case "${normalized}" in
                "${INST_DIR_REAL}/${reserved}"|\
                "${INST_DIR_REAL}/${reserved}/"*) return 0 ;;
            esac
            case "${INST_DIR_REAL}/${reserved}" in
                "${normalized}/"*) return 0 ;;
            esac
        else
            case "${normalized}" in
                "${INST_DIR_REAL}/${reserved}"|\
                "${INST_DIR_REAL}/${reserved}/"*) return 0 ;;
            esac
        fi
    done
    case "${normalized}" in
        "${INST_DIR_REAL}/node.json"|"${INST_DIR_REAL}/config.json"|\
        "${INST_DIR_REAL}/.rmd-node-instance"|\
        "${INST_DIR_REAL}/.rmd-node-keep-data") return 0 ;;
    esac
    if [ "${normalized}" = "${INST_DIR_REAL}/data/panels" ]; then
        return 0
    fi
    if [ "${kind}" = "file" ] \
        && [ "${normalized}" = "${INST_DIR_REAL}/data" ]; then
        return 0
    fi
    return 1
}
require_nonreserved_config_path() { # <field> <path> <dir|file> [allow...]
    local field="$1" path="$2" kind="$3"; shift 3
    require_contained_config_path "${field}" "${path}"
    if config_path_reserved "$(normalize_config_path "${path}")" \
            "${kind}" "$@"; then
        die "کانفیگ ${INST_DIR_REAL}/node.json خراب است: ${field} (${path}) روی زیرساخت رزروشدهٔ نمونه (bin/certs/backups/logs/run/nodes یا فایل‌های خود نمونه) نشسته است؛ چیزی تغییر نکرد. یک پوشه/فایل اختصاصی داخل ${INST_DIR_REAL}/data انتخاب کنید."
    fi
}

# The instance data_dir the agent actually stages updates in
# (round 10): a custom data_dir in node.json used to kill
# staged updates -- the watcher path unit and the root helper
# both hardcoded <instance>/data/update-staged.json, so the
# meta file the agent wrote in the custom dir was never seen.
# Resolve it from the config (top-level data_dir only, panels[]
# entries are per-connection), contained and normalized, with
# the historical default when absent/invalid.
INST_CFG_DATA_DIR_REAL=""
instance_data_dir_real() {
    if [ -n "${INST_CFG_DATA_DIR_REAL:-}" ]; then
        printf '%s' "${INST_CFG_DATA_DIR_REAL}"
        return 0
    fi
    local _data=""
    if [ -f "${INST_CONFIG:-}" ]; then
        _data="$(preserved_config_values "${INST_CONFIG}" 2>/dev/null \
            | sed -n 's/^data_dir=//p' | head -n 1)"
    fi
    if [ -n "${_data}" ] && config_path_contained "${_data}" \
        && ! config_path_reserved \
            "$(normalize_config_path "${_data}")" dir; then
        normalize_config_path "${_data}"
    else
        printf '%s/data' "${INST_DIR_REAL}"
    fi
}
instance_data_fs_dir() {
    config_fs_path "$(instance_data_dir_real)"
}

panel_data_fs_dir() { # panel_data_fs_dir <name>
    local idx
    if idx="$(panel_index "$1")"; then
        config_fs_path "${PANEL_DATA_DIRS[$idx]}"
    else
        printf '%s/data/panels/%s' "${INST_DIR}" "$1"
    fi
}

panel_join_fs_file() { # panel_join_fs_file <name>
    local idx
    if idx="$(panel_index "$1")"; then
        config_fs_path "${PANEL_JOIN_FILES[$idx]}"
    else
        printf '%s/data/panels/%s/join-code' "${INST_DIR}" "$1"
    fi
}

# خواندن panels[] از node.json همین نمونه. ترتیب فیلدهای هر ورودی مهم
# نیست و data_dir/join_code_file اختیاری‌اند (پیش‌فرضشان همان مسیر
# canonical باینری است)؛ ورودی ناقص یا تکراری یعنی کانفیگ خراب و هیچ
# تغییری داده نمی‌شود. کانفیگ قدیمیِ بدون panels ولی با panel_url سطح
# بالا، به یک اتصال با اسم خود نمونه مهاجرت می‌کند (در حافظه؛ با نوشتن
# بعدی کانفیگ panels[] می‌شود).
load_panels() {
    reset_panels
    [ -f "${INST_CONFIG}" ] || return 0
    [ "${VALIDATE_CONFIG:-0}" = "1" ] && validate_node_config "${INST_CONFIG}"
    local line key value pname="" purl="" pdata="" pjoin="" in_panels=0 seen=0
    while IFS= read -r line || [ -n "${line}" ]; do
        key="$(printf '%s' "${line}" | sed -n 's/^[[:space:]]*"\([a-z_]*\)"[[:space:]]*:.*/\1/p')"
        value="$(printf '%s' "${line}" | sed -n 's/^[[:space:]]*"[a-z_]*"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')"
        if [ "${in_panels}" != "1" ]; then
            [ "${key}" = "panels" ] && in_panels=1
            continue
        fi
        case "$(printf '%s' "${line}" | tr -d '[:space:]')" in
            ']') in_panels=0; continue ;;
            '{') pname=""; purl=""; pdata=""; pjoin=""; seen=0; continue ;;
            '}')
                [ "${seen}" = "1" ] || continue
                valid_name "${pname}" \
                    || die "کانفیگ ${INST_DIR_REAL}/node.json خراب است: نام اتصال در panels معتبر نیست. چیزی تغییر نکرد."
                case "${purl}" in
                    https://*) : ;;
                    *) die "کانفیگ ${INST_DIR_REAL}/node.json خراب است: panel_url اتصال «${pname}» معتبر نیست. چیزی تغییر نکرد." ;;
                esac
                [ -n "${pdata}" ] || pdata="$(panel_canonical_data_dir "${pname}")"
                [ -n "${pjoin}" ] || pjoin="${pdata}/join-code"
                require_nonreserved_config_path "data_dir اتصال «${pname}»" "${pdata}" dir
                require_nonreserved_config_path "join_code_file اتصال «${pname}»" "${pjoin}" file
                pdata="$(normalize_config_path "${pdata}")"
                pjoin="$(normalize_config_path "${pjoin}")"
                if panel_index "${pname}" >/dev/null; then
                    die "کانفیگ ${INST_DIR_REAL}/node.json خراب است: اتصال «${pname}» دوبار در panels آمده است. چیزی تغییر نکرد."
                fi
                local existing_i
                for existing_i in "${!PANEL_NAMES[@]}"; do
                    if [ "${PANEL_DATA_DIRS[$existing_i]}" = "${pdata}" ] \
                        || [ "${PANEL_JOIN_FILES[$existing_i]}" = "${pjoin}" ]; then
                        die "کانفیگ ${INST_DIR_REAL}/node.json خراب است: اتصال «${pname}» data_dir یا join_code_file مشترک با اتصال دیگری دارد. چیزی تغییر نکرد."
                    fi
                done
                add_panel_entry "${pname}" "${purl}" "${pdata}" "${pjoin}"
                pname=""; purl=""; pdata=""; pjoin=""; seen=0
                continue
                ;;
        esac
        [ -n "${key}" ] || continue
        seen=1
        case "${key}" in
            name) pname="${value}" ;;
            panel_url) purl="${value}" ;;
            data_dir) pdata="${value}" ;;
            join_code_file) pjoin="${value}" ;;
        esac
    done <<EOF_PANELS
$(json_split "${INST_CONFIG}")
EOF_PANELS
    if [ "${#PANEL_NAMES[@]}" -eq 0 ]; then
        # مهاجرت کانفیگ قدیمی: panel_url سطح بالا = اتصال خود نمونه.
        local legacy_url
        legacy_url="$(sed -n 's/.*"panel_url"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "${INST_CONFIG}" | head -n 1)"
        case "${legacy_url}" in
            https://*) add_panel_entry "${INST_NAME}" "${legacy_url}" ;;
        esac
    fi
}

# پوشهٔ دادهٔ هر اتصال (0700، مالک کاربر نمونه)؛ credential و کلید هر
# مشتری فقط داخل پوشهٔ خودش ساخته می‌شود.
ensure_panel_dirs() {
    local i dir
    # Round 13: a planted symlink at data/, data/panels/ or a
    # panel dir sent root mkdir/chmod/chown and the credential
    # copy outside the instance. Refuse every link in the
    # fixed tree and in each panel dir before touching it.
    assert_instance_tree_safe
    mkdir -p "${INST_DIR}/data/panels"
    assert_instance_tree_safe
    chmod 0700 "${INST_DIR}/data" "${INST_DIR}/data/panels"
    chown "${INST_USER}:${INST_USER}" "${INST_DIR}/data" "${INST_DIR}/data/panels" 2>/dev/null || true
    for i in "${!PANEL_NAMES[@]}"; do
        dir="$(panel_data_fs_dir "${PANEL_NAMES[$i]}")"
        case "${dir}" in
            "${INST_DIR}/"*) : ;;
            *) continue ;; # data_dir بیرون نمونه را نصاب نمی‌سازد/دست نمی‌زند
        esac
        if [ -L "${dir}" ] || { [ -e "${dir}" ] && [ ! -d "${dir}" ]; }; then
            die "پوشهٔ دادهٔ اتصال «${PANEL_NAMES[$i]}» symlink یا فایل است و استفاده نمی‌شود؛ چیزی تغییر نکرد. آن را دستی بررسی کنید."
        fi
        mkdir -p "${dir}"
        if [ -L "${dir}" ] || [ ! -d "${dir}" ]; then
            die "پوشهٔ دادهٔ اتصال «${PANEL_NAMES[$i]}» ساخته نشد؛ چیزی تغییر نکرد."
        fi
        chmod 0700 "${dir}"
        chown "${INST_USER}:${INST_USER}" "${dir}" 2>/dev/null || true
        # مهاجرت credential قدیمیِ سطح نمونه به پوشهٔ اتصال خودش (کپی،
        # نه جابه‌جایی؛ اصلش برای برگشت می‌ماند). Atomic via a
        # unique mktemp (O_EXCL) + rename: a planted symlink at
        # the destination or a predictable temp name must not
        # redirect this root copy of a credential.
        if [ "${PANEL_NAMES[$i]}" = "${INST_NAME}" ] \
            && [ -f "${INST_CREDENTIAL_FILE}" ] \
            && [ ! -L "${INST_CREDENTIAL_FILE}" ] \
            && [ ! -e "${dir}/node-credential.json" ] \
            && [ ! -L "${dir}/node-credential.json" ]; then
            local cred_tmp
            cred_tmp="$(mktemp "${dir}/.credential.XXXXXX")" \
                || die "کپی credential اتصال ساخته نشد؛ چیزی تغییر نکرد."
            if ! cp -f "${INST_CREDENTIAL_FILE}" "${cred_tmp}" \
                || ! cmp -s "${INST_CREDENTIAL_FILE}" "${cred_tmp}"; then
                rm -f "${cred_tmp}"
                die "کپی credential اتصال کامل نشد؛ چیزی تغییر نکرد."
            fi
            chmod 0600 "${cred_tmp}"
            chown "${INST_USER}:${INST_USER}" "${cred_tmp}" 2>/dev/null || true
            fsync_path "${cred_tmp}"
            mv -f "${cred_tmp}" "${dir}/node-credential.json"
            fsync_path "${dir}"
        fi
    done
}

write_panel_join_code() { # write_panel_join_code <name> <code>
    local file dir tmp
    file="$(panel_join_fs_file "$1")"
    dir="$(dirname "${file}")"
    [ -L "${dir}" ] && die "پوشهٔ کد اتصال symlink است و استفاده نمی‌شود؛ چیزی تغییر نکرد."
    mkdir -p "${dir}"
    [ -L "${dir}" ] && die "پوشهٔ کد اتصال symlink است و استفاده نمی‌شود؛ چیزی تغییر نکرد."
    chmod 0700 "${dir}"
    chown "${INST_USER}:${INST_USER}" "${dir}" 2>/dev/null || true
    # mktemp + rename: a symlink planted at the join file or a
    # predictable .new name must not redirect this root write.
    tmp="$(mktemp "${dir}/.join-code.XXXXXX")" || die "فایل کد اتصال ساخته نشد؛ چیزی تغییر نکرد."
    printf '%s\n' "$2" > "${tmp}"
    chmod 0600 "${tmp}"
    chown "${INST_USER}:${INST_USER}" "${tmp}" 2>/dev/null || true
    mv -f "${tmp}" "${file}"
}

scrub_panel_join_code() { # scrub_panel_join_code <name>
    local file
    file="$(panel_join_fs_file "$1")"
    [ -e "${file}" ] || [ -L "${file}" ] || return 0
    # Never truncate through a planted symlink: remove the link.
    if [ -L "${file}" ]; then rm -f "${file}"; return 0; fi
    : > "${file}" 2>/dev/null || rm -f "${file}"
    chmod 0600 "${file}" 2>/dev/null || true
}

panel_joined() { # panel_joined <name>: credential جدا در پوشهٔ خودش
    local dir
    dir="$(panel_data_fs_dir "$1")"
    [ -f "${dir}/node-credential.json" ] && return 0
    [ -f "${dir}/credential.json" ] && return 0
    # credential قدیمیِ سطح نمونه فقط مال اتصال هم‌نام نمونه است.
    if [ "$1" = "${INST_NAME}" ] && [ -f "${INST_CREDENTIAL_FILE}" ]; then
        return 0
    fi
    return 1
}

panel_join_code_stored() { # panel_join_code_stored <name>
    local file
    file="$(panel_join_fs_file "$1")"
    [ -s "${file}" ] && grep -q '[^[:space:]]' "${file}"
}

status_file_bool() { # status_file_bool <file> <key>
    [ -f "$1" ] || return 1
    grep -Eq "\"$2\"[[:space:]]*:[[:space:]]*true" "$1"
}

# ورودی همین اتصال در panels[] داخل status.json سطح نمونه (دیمون فقط
# همان یک فایل را می‌نویسد؛ status جدا برای هر پنل وجود ندارد).
# خروجی: state<TAB>serving<TAB>approved<TAB>updated_at یا خالی.
panel_status_entry() { # panel_status_entry <name>
    [ -f "${INST_STATUS_FILE}" ] || return 0
    json_split "${INST_STATUS_FILE}" | awk -v want="$1" '
        function trim(x) { gsub(/^[ \t]+|[ \t]+$/, "", x); return x }
        {
            line = trim($0)
            if (line == "[") { if (section != "") depth++; next }
            if (line == "]") {
                if (section != "") { depth--; if (depth <= 0) section = "" }
                next
            }
            if (line == "{") {
                if (section == "panels") {
                    pname = ""; pstate = ""; pserving = 0; papproved = 0
                }
                next
            }
            if (line == "}") {
                if (section == "panels" && pname == want) {
                    printf "%s\t%d\t%d\t%.0f\n", pstate, pserving, papproved, updated
                    found = 1
                }
                next
            }
            if (!match(line, /^"[^"]+"[ \t]*:/)) next
            key = substr(line, 2, RLENGTH - 3)
            gsub(/[ \t]/, "", key)
            value = trim(substr(line, RLENGTH + 1))
            gsub(/^"|"$/, "", value)
            if (section == "" && key == "panels") { section = "panels"; depth = 0; next }
            if (section == "tenants") next
            if (section == "" && key == "tenants") { section = "tenants"; depth = 0; next }
            if (section == "panels") {
                if (key == "name") pname = value
                else if (key == "state") pstate = value
                else if (key == "serving") pserving = (value == "true")
                else if (key == "approved") papproved = (value == "true")
            } else if (section == "" && key == "updated_at") {
                updated = value + 0
            }
        }'
}

# خروجی: active | pending-approval | joining | not-joined | حالت خام
# دیمون (disabled/rejected/…) — فقط همان اتصال، از panels[] در
# status.json سطح نمونه؛ status قدیمی (دیمون خاموش) فعال حساب نمی‌شود.
panel_state() { # panel_state <name>
    local dir entry estate eserving eapproved eupdated interval now
    dir="$(panel_data_fs_dir "$1")"
    entry="$(panel_status_entry "$1")"
    if [ -n "${entry}" ]; then
        estate="$(printf '%s' "${entry}" | cut -f1)"
        eserving="$(printf '%s' "${entry}" | cut -f2)"
        eapproved="$(printf '%s' "${entry}" | cut -f3)"
        eupdated="$(printf '%s' "${entry}" | cut -f4)"
        interval="$(sed -n 's/.*"heartbeat_interval_sec"[[:space:]]*:[[:space:]]*\([0-9]*\).*/\1/p' "${INST_CONFIG}" 2>/dev/null | head -n 1)"
        case "${interval}" in ""|*[!0-9]*|0) interval=30 ;; esac
        now="$(date +%s)"
        case "${eupdated}" in ""|*[!0-9]*) eupdated=0 ;; esac
        if [ "${eupdated}" -eq 0 ] || [ $((now - eupdated)) -le $((3 * interval + 30)) ]; then
            if [ "${eserving}" = "1" ] || [ "${estate}" = "serving" ]; then
                printf 'active'; return 0
            fi
            case "${estate}" in
                pending_approval) printf 'pending-approval'; return 0 ;;
                joining) printf 'joining'; return 0 ;;
                unjoined)
                    if panel_join_code_stored "$1"; then
                        printf 'joining'
                    else
                        printf 'not-joined'
                    fi
                    return 0 ;;
                disabled|rejected|expired|credential_invalid|duplicate_credential|degraded|offline|error|stopped)
                    printf '%s' "${estate}"; return 0 ;;
            esac
            if [ "${eapproved}" = "1" ]; then
                printf 'pending-approval'; return 0
            fi
        fi
    fi
    if panel_joined "$1"; then
        if status_file_bool "${dir}/status.json" serving; then
            printf 'active'; return 0
        fi
        # status سطح نمونه فقط وقتی یک اتصال هست مال همان اتصال است.
        if [ "${#PANEL_NAMES[@]}" -le 1 ] && status_file_bool "${INST_STATUS_FILE}" serving; then
            printf 'active'; return 0
        fi
        printf 'pending-approval'; return 0
    fi
    if panel_join_code_stored "$1"; then
        printf 'joining'; return 0
    fi
    printf 'not-joined'
}

# رکورد قدیمیِ بدون پنل/کد جدا (نسخهٔ قبلی نصاب)؛ اتصال واقعی نیست و
# فقط برای پاک‌سازی/راهنمایی شناخته می‌شود.
legacy_record_dir() { # legacy_record_dir <name>
    printf '%s/nodes/%s' "${INST_DIR}" "$1"
}
legacy_record_exists() { # legacy_record_exists <name>
    [ -f "$(legacy_record_dir "$1")/.rmd-node-logical" ]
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
    # --yes is the robot form (the seller's bot runs the
    # command on the node server; the buyer only taps a
    # button): never read stdin or /dev/tty, never wait.
    # Callers that need a value fail with a clear message
    # and a non-zero exit instead of hanging on a prompt.
    [ "${ASSUME_YES:-0}" = "1" ] && return 0
    # فقط در اجرای تعاملی پرسیده می‌شود تا اجرای غیرتعاملی/تست گیر نکند.
    # وقتی اسکریپت با curl پایپ شده، stdin پایپ است ولی ترمینال واقعی
    # همان /dev/tty است؛ آدرس پنل و کد هم باید از همان‌جا پرسیده شوند.
    if { [ -t 0 ] || [ -p /dev/stdin ]; } && (exec 3<>/dev/tty) 2>/dev/null; then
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

# prompt_reinstall_token_mode: اجرای تعاملی reinstall (همان دکمه و دستور
# فعلی ربات فروشنده، بدون هیچ تغییری در ربات) اول دو گزینهٔ توکن را
# نشان می‌دهد تا خود کاربر انتخاب کند. حالت غیرتعاملی ربات با --yes
# هرگز پرسش ندارد: بدون --new-token همان توکن قبلی و با --new-token
# توکن جدید، دقیقاً مثل قبل. انتخاب صریح --new-token هم پرسش ندارد.
# بدون ترمینال واقعی هم پرسش و انتظار ورودی نیست و پیش‌فرض امن همان
# توکن قبلی می‌ماند. ورودی نامعتبر یا EOF نصب مجدد را قبل از هر
# تغییری متوقف می‌کند و نود قبلی سالم می‌ماند.
prompt_reinstall_token_mode() {
    [ "${ASSUME_YES}" = "1" ] && return 0
    [ "${NEW_TOKEN_GIVEN}" = "1" ] && return 0
    { [ -t 0 ] || [ -p /dev/stdin ]; } || return 0
    (exec 3<>/dev/tty) 2>/dev/null || return 0
    info "نصب مجدد نود — توکن چطور باشد؟"
    info "  1) نصب مجدد با همان توکن قبلی"
    info "  2) نصب مجدد با توکن جدید"
    ask "شمارهٔ گزینه را وارد کنید (1 یا 2): " 0
    local choice
    choice="$(printf '%s' "${ASK_VALUE}" | normalize_digits | tr -d '[:space:]')"
    ASK_VALUE=""
    case "${choice}" in
        1) NEW_TOKEN=0 ;;
        2) NEW_TOKEN=1 ;;
        *) die "گزینهٔ معتبری انتخاب نشد و نصب مجدد انجام نشد؛ نود قبلی سالم ماند و هیچ توکنی صادر یا باطل نشد. دوباره اجرا کنید و 1 (همان توکن قبلی) یا 2 (توکن جدید) را وارد کنید." ;;
    esac
}

# رقم‌های فارسی/عربی انتخاب شماره‌ای به رقم انگلیسی. جایگزینی جدا جدا
# است، نه sed y: در locale POSIX طول رشته‌های y برابر حساب نمی‌شود و
# تبدیل با خطا خالی برمی‌گشت.
normalize_digits() {
    sed -e 's/۰/0/g' -e 's/۱/1/g' -e 's/۲/2/g' -e 's/۳/3/g' \
        -e 's/۴/4/g' -e 's/۵/5/g' -e 's/۶/6/g' -e 's/۷/7/g' \
        -e 's/۸/8/g' -e 's/۹/9/g' \
        -e 's/٠/0/g' -e 's/١/1/g' -e 's/٢/2/g' -e 's/٣/3/g' \
        -e 's/٤/4/g' -e 's/٥/5/g' -e 's/٦/6/g' -e 's/٧/7/g' \
        -e 's/٨/8/g' -e 's/٩/9/g'
}

require_root() {
    if [ "${FAKE_ROOT}" = "1" ]; then
        return 0
    fi
    if [ "$(id -u)" -ne 0 ]; then
        die "این دستور باید با دسترسی root اجرا شود. دستور را با sudo اجرا کنید."
    fi
}

# One mutating operation per INSTANCE at a time (install/join/
# update/restart/uninstall + the root staged-update helper +
# the Go applier): all of them take the same
# /run/lock/rmd-node-<instance>.lock, so operations on one
# instance cannot interleave snapshot/replace/rollback, while
# different instances stay independent. Read-only commands
# (preflight/status/usage/logs/list) never lock.
INSTALLER_LOCK_HELD=0
# Panel reinstall: the root helper ancestor already holds the
# instance flock and says so; this process must neither flock
# against itself nor unlock the helper's lock on release.
INSTALLER_LOCK_EXTERNAL=0
if [ "${RMD_NODE_INSTALLER_LOCK_HELD:-}" = "1" ]; then
    INSTALLER_LOCK_HELD=1
    INSTALLER_LOCK_EXTERNAL=1
fi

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
acquire_installer_lock() {
    [ "${INSTALLER_LOCK_HELD}" = "1" ] && return 0
    # Dry-run of an existing instance also locks (round 15):
    # reading config/credentials while another operation
    # mutates them is a race, and the old dry-run even rebuilt
    # node.json before the dry-run check.
    local lock_name="${INST_NAME:-${NAME:-}}"
    valid_name "${lock_name}" \
        || die "نام نمونه برای قفل عملیات مشخص نیست؛ چیزی تغییر نکرد."
    if ! command -v flock >/dev/null 2>&1; then
        die "flock روی این سرور نیست و قفل عملیات ممکن نیست؛ چیزی تغییر نکرد و کد مصرف نشد. پکیج util-linux را نصب کنید و دوباره اجرا کنید."
    fi
    local lock_dir="${ROOT}/run/lock"
    if ! secure_lock_open 9 "${lock_dir}/rmd-node-${lock_name}.lock" root; then
        die "فایل قفل نمونه امن نیست (symlink، مالک/مجوز نامعتبر یا غیرقابل‌نوشتن) و عملیات بدون قفل ادامه پیدا نمی‌کند؛ چیزی تغییر نکرد و کد مصرف نشد. دستور را با sudo اجرا کنید و اگر symlink است خودتان حذفش کنید."
    fi
    if ! flock -n 9; then
        die "یک عملیات نصب/آپدیت دیگر روی همین نمونهٔ نود همین حالا در حال اجراست؛ صبر کنید تمام شود و دوباره اجرا کنید. چیزی تغییر نکرد و کد مصرف نشد."
    fi
    INSTALLER_LOCK_HELD=1
}

# release_installer_lock: drop the instance flock early
# (round 13) so the staged-update watcher/helper started at
# the end of a successful install can take it immediately
# instead of queueing behind this process for its whole
# 240s wait and losing the staged update.
release_installer_lock() {
    # The helper ancestor owns the lock (panel reinstall): never
    # unlock it from here, or a queued helper could interleave
    # with the applier still writing the reinstall result.
    [ "${INSTALLER_LOCK_EXTERNAL}" = "1" ] && return 0
    [ "${INSTALLER_LOCK_HELD}" = "1" ] || return 0
    INSTALLER_LOCK_HELD=0
    if command -v flock >/dev/null 2>&1; then
        flock -u 9 2>/dev/null || true
    fi
    # No 2>/dev/null here: exec with only redirections
    # applies them to the whole shell, which would silence
    # every later warn() on stderr.
    exec 9>&- || true
}

# config_snapshot_hash / require_config_unchanged (round
# 13): config+manifest are read before the instance lock
# for prompts/preflight; after taking the lock the exact
# bytes are re-checked, so a concurrent operation that
# changed them in between cannot be silently overwritten
# from the stale in-memory copy. The join code is not yet
# consumed at that point, so refusing is safe.
config_snapshot_hash() {
    local f
    for f in "${INST_CONFIG:-}" "${INST_MANIFEST:-}" \
             "${INST_KEEP_DATA_FILE:-}"; do
        if [ -n "${f}" ] && [ -f "${f}" ] && [ ! -L "${f}" ]; then
            sha256sum "${f}" 2>/dev/null | awk '{print $1}'
        else
            printf 'absent\n'
        fi
    done | sha256sum | awk '{print $1}'
}
require_config_unchanged() { # <snapshot>
    [ -n "${1:-}" ] || return 0
    if [ "$(config_snapshot_hash)" != "$1" ]; then
        die "کانفیگ/مشخصات همین نمونه هم‌زمان توسط عملیات دیگری عوض شد؛ چیزی تغییر نکرد و کد مصرف نشد. دستور را دوباره اجرا کنید."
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
    ip -o -4 addr show scope global 2>/dev/null | awk '{split($4, a, "/"); print a[1]}' || true
}

# IP پیش‌فرض خروجی همین سرور (فقط خواندن route؛ هیچ ترافیکی فرستاده نمی‌شود).
default_route_ipv4() {
    ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i=1;i<=NF;i++) if ($i=="src") {print $(i+1); exit}}' || true
}

is_private_ipv4() {
    case "$1" in
        10.*|192.168.*|169.254.*) return 0 ;;
        172.1[6-9].*|172.2[0-9].*|172.3[01].*) return 0 ;;
        *) return 1 ;;
    esac
}

# nat_forward_text (round 48): the exact port list a NAT/router
# in front of this node must forward. The old NAT texts named
# only 53/80/443, so DoT/DoH (853/8443) and the game relay
# ports stayed refused behind NAT with no hint why.
# --disable-extra-ports binds only 53/80/443 and says so.
nat_forward_text() {
    if [ "${DISABLE_EXTRA:-0}" = "1" ]; then
        printf '%s' "53 (UDP/TCP) و 80/443"
    else
        printf '%s' "53 (UDP/TCP) و 80/443 و 853/8443 (DoT/DoH) و پورت‌های بازی 5222/5223/2099/8393 و پلی‌استیشن 3478/3479/3480/8080"
    fi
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
    # hostname -f روی سروری که اسمش در DNS/hosts نیست خطا می‌دهد؛ دامنه
    # اختیاری است، پس این خطا نباید نصب را خاموش متوقف کند.
    host="$(hostname -f 2>/dev/null | head -n 1 | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]' || true)"
    case "${host}" in
        ""|localhost|*.local|*.lan|*.home|*.internal) DOMAIN="" ;;
        *)
            if valid_domain "${host}"; then DOMAIN="${host}"; else DOMAIN=""; fi
            ;;
    esac
    if [ -n "${DOMAIN}" ]; then DOMAIN_SOURCE="auto"; else DOMAIN_SOURCE="none"; fi
}

# وضعیت اتصال/تأیید از روی credential و status.json خود همان اتصال؛
# محتوای credential خوانده/چاپ نمی‌شود، فقط بودنش بررسی می‌شود.
node_joined() {
    # آیا دست‌کم یک اتصال این نمونه وصل شده است؟
    local i
    for i in "${!PANEL_NAMES[@]}"; do
        panel_joined "${PANEL_NAMES[$i]}" && return 0
    done
    [ "${#PANEL_NAMES[@]}" -eq 0 ] && [ -f "${INST_CREDENTIAL_FILE}" ]
}

join_code_stored() {
    local i
    for i in "${!PANEL_NAMES[@]}"; do
        panel_join_code_stored "${PANEL_NAMES[$i]}" && return 0
    done
    [ -f "${INST_ENV_FILE}" ] && grep -q '^WPDNS_NODE_JOIN_CODE=.\+' "${INST_ENV_FILE}"
}

status_json_bool() { # status_json_bool <key> (status سطح نمونه)
    status_file_bool "${INST_STATUS_FILE}" "$1"
}

status_json_state() {
    [ -f "${INST_STATUS_FILE}" ] || return 0
    sed -n 's/.*"state"[[:space:]]*:[[:space:]]*"\([a-z-]*\)".*/\1/p' "${INST_STATUS_FILE}" | head -n 1
}

# بدون آرگومان: وضعیت کلی نمونه. با اسم نود: فقط همان اتصال.
# خروجی: active | pending-approval | joining | not-joined
derive_join_state() { # derive_join_state [node-name]
    if [ -n "${1:-}" ]; then
        panel_state "$1"; return 0
    fi
    local i st any_pending=0 any_joining=0 any_active=0 other_state=""
    for i in "${!PANEL_NAMES[@]}"; do
        st="$(panel_state "${PANEL_NAMES[$i]}")"
        case "${st}" in
            active) any_active=1 ;;
            pending-approval) any_pending=1 ;;
            joining) any_joining=1 ;;
            not-joined) : ;;
            *) [ -n "${other_state}" ] || other_state="${st}" ;;
        esac
    done
    if [ "${any_pending}" = "1" ]; then printf 'pending-approval'; return 0; fi
    if [ "${any_active}" = "1" ]; then printf 'active'; return 0; fi
    if [ "${any_joining}" = "1" ]; then printf 'joining'; return 0; fi
    if [ -n "${other_state}" ]; then printf '%s' "${other_state}"; return 0; fi
    if [ "${#PANEL_NAMES[@]}" -eq 0 ] && [ -f "${INST_CREDENTIAL_FILE}" ]; then
        if status_json_bool serving; then printf 'active'; else printf 'pending-approval'; fi
        return 0
    fi
    if join_code_stored; then printf 'joining'; return 0; fi
    printf 'not-joined'
}

print_join_state() { # print_join_state <state> [node-name]
    local node_label="${2:-${TARGET_PANEL_NAME:-${NAME}}}"
    case "$1" in
        active)
            ok "نود «${node_label}» در پنل خودش تأیید شده و سرویس کاربر نهایی روی ${BIND_IP} فعال است (DNS 53، HTTP 80، HTTPS/SNI 443)."
            ;;
        pending-approval)
            ok "اتصال outbound نود «${node_label}» به پنل خودش برقرار است؛ منتظر تأیید مدیر در پنل همان مشتری بمانید."
            info "تا تأیید مدیر، سرویس کاربر نهایی این نود فعال نیست. بعد از تأیید، نود خودش روی همین IP سرویس می‌دهد و لازم نیست دوباره نصب کنید."
            ;;
        joining)
            ok "درخواست اتصال outbound نود «${node_label}» به پنل خودش در حال ارسال است؛ منتظر تأیید مدیر در پنل همان مشتری بمانید."
            info "تا تأیید مدیر، سرویس کاربر نهایی این نود فعال نیست. وضعیت را با status ببینید؛ اگر کد منقضی شده بود، از پنل همان مشتری کد تازه بگیرید و join را دوباره اجرا کنید."
            ;;
        not-joined)
            warn "نود «${node_label}» هنوز به پنل خودش وصل نشده است؛ از پنل همان مشتری کد یک‌بارمصرف تازه بگیرید و اجرا کنید: sudo bash install-rmd-node.sh join --name ${node_label}"
            info "تا اتصال و تأیید مدیر در پنل همان مشتری، سرویس کاربر نهایی این نود فعال نیست."
            ;;
        *)
            warn "وضعیت نود «${node_label}» در پنل خودش: $1 — سرویس کاربر نهایی این نود فعال نیست؛ در پنل همان مشتری بررسی کنید و وضعیت را با status ببینید."
            ;;
    esac
}

# فهرست شنونده‌های فعلی: proto<TAB>addr<TAB>port<TAB>pid<TAB>proc
collect_listeners() {
    LISTENERS_FILE="$(mktemp "${TMPDIR:-/tmp}/rmd-node-listeners.XXXXXX")"
    if ! command -v ss >/dev/null 2>&1; then
        die "ابزار ss پیدا نشد (بستهٔ iproute2). بدون بررسی پورت، روی سرور مشترک نصب نمی‌کنیم؛ اول iproute2 را نصب کنید."
    fi
    if ! ss -H -lntup 2>/dev/null | awk '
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
        }' > "${LISTENERS_FILE}"; then
        die "بررسی پورت‌های سرور با ss ناموفق بود؛ بدون بررسی پورت نصب نمی‌کنیم و چیزی تغییر نکرد و کد مصرف نشد."
    fi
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
            local other
            other="$(sed -n 's/.*rmd-node-\([a-z0-9-]*\)\.service.*/\1/p' "${cgroup_file}" | head -n 1)"
            if [ -n "${other}" ]; then
                printf 'own-other:%s' "${other}"; return 0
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
            own-other:*)
                if [ -n "${ADD_TO_GATEWAY}" ] && [ "${owner#own-other:}" = "${ADD_TO_GATEWAY}" ]; then
                    info "  ${proto}/${port} (${label}): در اختیار gateway موجود «${ADD_TO_GATEWAY}» است؛ نود تازه اتصال جدا به همان درگاه مشترک می‌شود و bind جدا نمی‌گیرد."
                else
                    CONFLICTS=$((CONFLICTS + 1))
                    CONFLICT_REPORT="${CONFLICT_REPORT}
  - ${proto}/${port} (${label}) روی ${BIND_IP} در اختیار نمونهٔ RMD «${owner#own-other:}» روی همین IP است. روی یک IP فقط یک gateway می‌تواند 53/80/443 را بگیرد؛ نود تازه را با install و اسم و آدرس پنل و کد همان مشتری به‌عنوان اتصال جدا به همان gateway اضافه کنید (بدون --mode standalone)، یا IP جدا بدهید."
                fi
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

# check_port_optional (round 71): best-effort relay ports
# (PlayStation 3478/3479/3480/8080). Occupied by another
# service is degraded, not a conflict: the node installs and
# serves without that port, DNS treats it as unrelayable,
# and heartbeat health reports the bind failure. It must
# never die here the way a required port does, and never
# pass silently either.
check_port_optional() { # check_port_optional <port> <label>
    local port="$1" label="$2"
    local found=0 lproto laddr lport lpid lproc owner
    while IFS="$(printf '\t')" read -r lproto laddr lport lpid lproc; do
        [ "${lproto}" = "tcp" ] || continue
        [ "${lport}" = "${port}" ] || continue
        case "${laddr}" in
            "${BIND_IP}"|"0.0.0.0"|"::"|"*"|"") : ;;
            *) continue ;;
        esac
        found=1
        owner="$(listener_owner "${lpid}" "${lproc}")"
        case "${owner}" in
            own)
                info "  tcp/${port} (${label}): در اختیار همین نمونه است (نصب دوباره/آپدیت)."
                ;;
            own-other:*)
                if [ -n "${ADD_TO_GATEWAY}" ] && [ "${owner#own-other:}" = "${ADD_TO_GATEWAY}" ]; then
                    info "  tcp/${port} (${label}): در اختیار gateway موجود «${ADD_TO_GATEWAY}» است؛ bind جدا گرفته نمی‌شود."
                else
                    warn "  tcp/${port} (${label}): در اختیار نمونهٔ RMD «${owner#own-other:}» روی همین IP است؛ این پورت degraded می‌ماند و بقیهٔ نود نصب می‌شود."
                fi
                ;;
            *)
                warn "  tcp/${port} (${label}): روی ${BIND_IP} اشغال است${lproc:+ (پروسه: ${lproc}${lpid:+، pid ${lpid}})}؛ این سرویس دست‌نخورده می‌ماند، نود بدون این پورت نصب می‌شود (degraded) و در گزارش سلامت پنل دیده می‌شود."
                ;;
        esac
    done < "${LISTENERS_FILE}"
    if [ "${found}" = "0" ]; then
        info "  tcp/${port} (${label}): روی ${BIND_IP} آزاد است."
    fi
}

# Round 14: manifest lost/corrupt but node.json + credential
# healthy is a recoverable instance, not a foreign collision
# and not "not found". Identity proof: node.json is a real
# file naming this instance (or carrying panels[]) AND a
# credential (or stored join code) exists in its data dirs.
instance_credential_present() { # instance_credential_present <dir>
    local f
    for f in "$1/data/node-credential.json" "$1/data/credential.json" \
             "$1"/data/panels/*/node-credential.json \
             "$1"/data/panels/*/credential.json; do
        [ -f "${f}" ] && [ ! -L "${f}" ] && [ -s "${f}" ] && return 0
    done
    for f in "$1"/data/panels/*/join-code; do
        [ -f "${f}" ] && [ ! -L "${f}" ] && [ -s "${f}" ] && return 0
    done
    return 1
}

# config_string_field <node.json> <key>: first string value.
config_string_field() {
    [ -f "$1" ] && [ ! -L "$1" ] || return 0
    sed -n "s/.*\"$2\"[[:space:]]*:[[:space:]]*\"\([^\"]*\)\".*/\1/p" \
        "$1" 2>/dev/null | head -n 1
}

instance_recoverable() { # instance_recoverable <dir> <name>
    local dir="$1" name="$2" cfg="$1/node.json"
    [ -d "${dir}" ] && [ ! -L "${dir}" ] || return 1
    [ -f "${cfg}" ] && [ ! -L "${cfg}" ] && [ -s "${cfg}" ] || return 1
    instance_credential_present "${dir}" || return 1
    if command -v python3 >/dev/null 2>&1; then
        python3 - "${cfg}" "${name}" <<'PYEOF' 2>/dev/null
import json, sys
try:
    cfg = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception:
    raise SystemExit(1)
if not isinstance(cfg, dict):
    raise SystemExit(1)
name = sys.argv[2]
panels = cfg.get("panels")
if cfg.get("name") == name:
    raise SystemExit(0)
if isinstance(panels, list) and panels and all(
        isinstance(e, dict) and e.get("name") and
        str(e.get("panel_url") or "").startswith("https://")
        for e in panels):
    raise SystemExit(0)
raise SystemExit(1)
PYEOF
        return $?
    fi
    [ "$(config_string_field "${cfg}" name)" = "${name}" ] \
        || grep -q '"panels"' "${cfg}" 2>/dev/null
}

# نمونه‌های RMD موجود روی همین سرور (از روی manifestها؛ فقط خواندن).
scan_instances() {
    local dir manifest iname imode iip
    for dir in "${ROOT}"/opt/rmd-node-*; do
        [ -d "${dir}" ] && [ ! -L "${dir}" ] || continue
        manifest="${dir}/.rmd-node-instance"
        [ -f "${manifest}" ] && [ ! -L "${manifest}" ] || continue
        iname="$(manifest_get "${manifest}" name)"
        # Round 13: the manifest name reaches instance_paths
        # (paths, unit names, user names) in every consumer.
        # An invalid or directory-mismatched name is not an
        # instance this installer may act on -- skip it here
        # so no consumer ever sees it.
        valid_name "${iname}" || continue
        [ "${dir}" = "${ROOT}/opt/rmd-node-${iname}" ] || continue
        imode="$(manifest_get "${manifest}" mode)"
        case "${imode}" in gateway|standalone) : ;; *) imode="standalone" ;; esac
        iip="$(manifest_get "${manifest}" ip)"
        valid_ipv4 "${iip}" || iip=""
        printf '%s\t%s\t%s\n' "${iname}" "${imode}" "${iip}"
    done
}

# نمونهٔ RMD روی یک IP (به‌جز نام داده‌شده)؛ خروجی در FOUND_INSTANCE.
FOUND_INSTANCE=""
FOUND_INSTANCE_COUNT=0
find_instance_on_ip() { # find_instance_on_ip <ip> <exclude-name>
    FOUND_INSTANCE=""; FOUND_INSTANCE_COUNT=0
    local iname imode iip
    while IFS="$(printf '\t')" read -r iname imode iip; do
        [ -n "${iname}" ] || continue
        [ "${iname}" = "$2" ] && continue
        if [ "${iip}" = "$1" ]; then
            FOUND_INSTANCE_COUNT=$((FOUND_INSTANCE_COUNT + 1))
            [ -n "${FOUND_INSTANCE}" ] || FOUND_INSTANCE="${iname}"
        fi
    done <<EOF_FIND_IP
$(scan_instances)
EOF_FIND_IP
    [ "${FOUND_INSTANCE_COUNT}" -ge 1 ]
}

# اتصال پنل با این اسم در کدام نمونه است؟ خروجی در CONN_GATEWAY و
# CONN_COUNT. هر اتصال فقط در panels[] نمونهٔ خودش پیدا می‌شود.
CONN_GATEWAY=""
CONN_GATEWAYS=""
CONN_COUNT=0
find_panel_connection() { # find_panel_connection <node-name>
    CONN_GATEWAY=""; CONN_GATEWAYS=""; CONN_COUNT=0
    local iname ikind
    # Round 14: keep-data and manifest-lost (recovered)
    # gateways too -- `reinstall --name <connection>` on a
    # keep-data gateway used to report the connection as
    # not found because only manifest instances were scanned.
    while IFS="$(printf '\t')" read -r iname ikind; do
        [ -n "${iname}" ] || continue
        instance_paths "${iname}"
        load_panels
        if panel_index "$1" >/dev/null; then
            CONN_COUNT=$((CONN_COUNT + 1))
            [ -n "${CONN_GATEWAY}" ] || CONN_GATEWAY="${iname}"
            CONN_GATEWAYS="${CONN_GATEWAYS} ${iname}"
        fi
    done <<EOF_FIND_CONN
$(scan_reinstall_candidates)
EOF_FIND_CONN
    [ "${CONN_COUNT}" -ge 1 ]
}

LEGACY_GATEWAY=""
LEGACY_COUNT=0
find_legacy_record() { # find_legacy_record <node-name>
    LEGACY_GATEWAY=""; LEGACY_COUNT=0
    local iname imode iip
    while IFS="$(printf '\t')" read -r iname imode iip; do
        [ -n "${iname}" ] || continue
        instance_paths "${iname}"
        if legacy_record_exists "$1"; then
            LEGACY_COUNT=$((LEGACY_COUNT + 1))
            [ -n "${LEGACY_GATEWAY}" ] || LEGACY_GATEWAY="${iname}"
        fi
    done <<EOF_FIND_LEGACY
$(scan_instances)
EOF_FIND_LEGACY
    [ "${LEGACY_COUNT}" -ge 1 ]
}

# فیلدهای manifest نمونهٔ جاری در متغیرهای سراسری (برای بازنویسی manifest
# بدون از دست دادن IP/دامنه/سقف‌ها وقتی فقط یک اتصال عوض شده است).
load_manifest_fields() {
    # Round 14: keep-data / manifest-lost instances read
    # their fields from the keep-data marker or node.json
    # instead of dying on an empty manifest.
    local manifest_src="${INST_MANIFEST}"
    if [ ! -f "${manifest_src}" ] && [ -f "${INST_KEEP_DATA_FILE}" ]; then
        manifest_src="${INST_KEEP_DATA_FILE}"
    fi
    MODE="$(manifest_get "${manifest_src}" mode)"
    if [ -z "${MODE}" ]; then
        MODE="$(config_string_field "${INST_CONFIG}" mode)"
    fi
    [ "${MODE}" = "gateway" ] || MODE="standalone"
    if [ "${#PANEL_NAMES[@]}" -gt 1 ]; then MODE="gateway"; fi
    BIND_IP="$(manifest_get "${manifest_src}" ip)"
    [ -n "${BIND_IP}" ] || BIND_IP="$(config_string_field "${INST_CONFIG}" bind_ip)"
    IP_SOURCE="$(manifest_get "${manifest_src}" ip_source)"
    [ -n "${IP_SOURCE}" ] || IP_SOURCE="existing"
    PUBLIC_IP="$(manifest_get "${manifest_src}" public_ip)"
    [ -n "${PUBLIC_IP}" ] || PUBLIC_IP="$(config_string_field "${INST_CONFIG}" public_ip)"
    [ -n "${PUBLIC_IP}" ] || PUBLIC_IP="${BIND_IP}"
    DOMAIN="$(manifest_get "${manifest_src}" domain)"
    [ -n "${DOMAIN}" ] || DOMAIN="$(config_string_field "${INST_CONFIG}" domain)"
    DOMAIN_SOURCE="$(manifest_get "${manifest_src}" domain_source)"
    [ -n "${DOMAIN_SOURCE}" ] || DOMAIN_SOURCE="existing"
    INSTANCE_ID="$(manifest_get "${manifest_src}" instance_id)"
    [ -n "${INSTANCE_ID}" ] || INSTANCE_ID="$(config_string_field "${INST_CONFIG}" instance_id)"
    CERT_READY="$(manifest_get "${manifest_src}" cert_ready)"
    case "${CERT_READY}" in 0|1) : ;; *) CERT_READY=0 ;; esac
    if [ "$(manifest_get "${manifest_src}" extra_ports)" = "disabled" ]; then
        DISABLE_EXTRA=1
    fi
    MEMORY_MAX="$(manifest_get "${manifest_src}" memory_max)"
    [ -n "${MEMORY_MAX}" ] || MEMORY_MAX="768M"
    CPU_QUOTA="$(manifest_get "${manifest_src}" cpu_quota)"
    [ -n "${CPU_QUOTA}" ] || CPU_QUOTA="100%"
    # Round 13: manifest fields are validated where they are
    # loaded, before any consumer writes them into node.json,
    # a unit, the manifest again or a certificate SAN.
    validate_identity_fields
    validate_resource_limits 1 1
    case "${IP_SOURCE}" in *[!A-Za-z0-9._-]*) IP_SOURCE="existing" ;; esac
    case "${DOMAIN_SOURCE}" in *[!A-Za-z0-9._-]*) DOMAIN_SOURCE="existing" ;; esac
}

known_services_report() {
    local units="" found="" name
    if command -v systemctl >/dev/null 2>&1; then
        units="$(systemctl list-units --type=service --state=running --no-legend --no-pager 2>/dev/null | awk '{print $1}' || true)"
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

# preflight_existing_instance: this run targets an instance
# that already exists (manifest present). Round 16: the resource
# gates below killed a healthy reinstall on a busy server --
# MemAvailable is low BECAUSE the node and its neighbours are
# running, and free disk is low because the existing data and
# backups already occupy it. A reinstall replaces in place and
# its snapshot space is checked exactly later; low resources
# are a warning there, not a refusal. Fresh installs keep the
# hard gate.
preflight_existing_instance() {
    [ -n "${NAME:-}" ] || return 1
    [ -f "${ROOT}/opt/rmd-node-${NAME}/.rmd-node-instance" ]
}

# cgroup_limits (round 18): the real resource ceiling inside an
# LXC/container is the cgroup limit, not the host's /proc. A
# 512MB container on a 64GB host passed the old preflight, then
# the node's MemoryMax=768M sat above the container cap and the
# OOM killer took the node (or the installer) at the parent
# level. Prints "<mem_max_kb> <mem_avail_kb> <cpu_cores_x100>"
# with "-" placeholders for unlimited/unknown. Reads cgroup v2
# (memory.max/current, cpu.max, walking up from our own cgroup
# path) and v1 (memory.limit_in_bytes/usage, cpu.cfs quota),
# all under ${ROOT} so fake-root tests can stage them.
cgroup_limits() {
    local mem_max_kb="" mem_avail_kb="" cpu_x100=""
    local cg_path="" line dir val cur quota period
    if [ -r "${ROOT}/proc/self/cgroup" ]; then
        cg_path="$(sed -n 's|^0::||p' "${ROOT}/proc/self/cgroup" 2>/dev/null | head -n 1)"
    fi
    # v2: walk from our cgroup up to the root; the tightest
    # finite memory.max and the smallest headroom win.
    dir="${ROOT}/sys/fs/cgroup${cg_path}"
    while :; do
        if [ -r "${dir}/memory.max" ]; then
            val="$(cat "${dir}/memory.max" 2>/dev/null || true)"
            case "${val}" in
                ''|*[!0-9]*) : ;;
                *)
                    val=$((val / 1024))
                    if [ -z "${mem_max_kb}" ] || [ "${val}" -lt "${mem_max_kb}" ]; then
                        mem_max_kb="${val}"
                    fi
                    cur=0
                    if [ -r "${dir}/memory.current" ]; then
                        cur="$(cat "${dir}/memory.current" 2>/dev/null || echo 0)"
                        case "${cur}" in ''|*[!0-9]*) cur=0 ;; esac
                        cur=$((cur / 1024))
                    fi
                    val=$((val - cur))
                    [ "${val}" -lt 0 ] && val=0
                    if [ -z "${mem_avail_kb}" ] || [ "${val}" -lt "${mem_avail_kb}" ]; then
                        mem_avail_kb="${val}"
                    fi
                    ;;
            esac
        fi
        if [ -r "${dir}/cpu.max" ]; then
            read -r quota period < "${dir}/cpu.max" 2>/dev/null || true
            case "${quota}" in
                ''|*[!0-9]*) : ;;
                *)
                    case "${period}" in ''|*[!0-9]*|0) period=100000 ;; esac
                    val=$((quota * 100 / period))
                    if [ -z "${cpu_x100}" ] || [ "${val}" -lt "${cpu_x100}" ]; then
                        cpu_x100="${val}"
                    fi
                    ;;
            esac
        fi
        [ "${dir}" = "${ROOT}/sys/fs/cgroup" ] && break
        dir="$(dirname "${dir}")"
        case "${dir}" in
            "${ROOT}/sys/fs/cgroup"|"${ROOT}/sys/fs/cgroup/"*) : ;;
            *) break ;;
        esac
    done
    # v1 fallback when v2 gave nothing.
    if [ -z "${mem_max_kb}" ] \
        && [ -r "${ROOT}/sys/fs/cgroup/memory/memory.limit_in_bytes" ]; then
        val="$(cat "${ROOT}/sys/fs/cgroup/memory/memory.limit_in_bytes" 2>/dev/null || true)"
        case "${val}" in
            ''|*[!0-9]*) : ;;
            *)
                # v1 "unlimited" is a huge sentinel near 2^63.
                if [ "${val}" -lt 1125899906842624 ]; then
                    mem_max_kb=$((val / 1024))
                    cur=0
                    if [ -r "${ROOT}/sys/fs/cgroup/memory/memory.usage_in_bytes" ]; then
                        cur="$(cat "${ROOT}/sys/fs/cgroup/memory/memory.usage_in_bytes" 2>/dev/null || echo 0)"
                        case "${cur}" in ''|*[!0-9]*) cur=0 ;; esac
                        cur=$((cur / 1024))
                    fi
                    mem_avail_kb=$((mem_max_kb - cur))
                    [ "${mem_avail_kb}" -lt 0 ] && mem_avail_kb=0
                fi
                ;;
        esac
    fi
    if [ -z "${cpu_x100}" ] \
        && [ -r "${ROOT}/sys/fs/cgroup/cpu/cpu.cfs_quota_us" ]; then
        quota="$(cat "${ROOT}/sys/fs/cgroup/cpu/cpu.cfs_quota_us" 2>/dev/null || true)"
        period="$(cat "${ROOT}/sys/fs/cgroup/cpu/cpu.cfs_period_us" 2>/dev/null || echo 100000)"
        case "${quota}" in
            ''|*[!0-9]*) : ;;
            *)
                case "${period}" in ''|*[!0-9]*|0) period=100000 ;; esac
                [ "${quota}" -gt 0 ] && cpu_x100=$((quota * 100 / period))
                ;;
        esac
    fi
    # '-' placeholders: empty fields would collapse in the
    # caller's read and shift cpu into the memory slot.
    printf '%s %s %s' "${mem_max_kb:--}" "${mem_avail_kb:--}" \
        "${cpu_x100:--}"
}
# container_kind: lxc/docker/etc when detectable, else empty.
container_kind() {
    local kind=""
    if [ -z "${ROOT}" ] && command -v systemd-detect-virt >/dev/null 2>&1; then
        kind="$(systemd-detect-virt --container 2>/dev/null || true)"
        [ "${kind}" = "none" ] && kind=""
    fi
    if [ -z "${kind}" ] && [ -r "${ROOT}/proc/1/environ" ]; then
        kind="$(tr '\0' '\n' < "${ROOT}/proc/1/environ" 2>/dev/null \
            | sed -n 's/^container=//p' | head -n 1)"
    fi
    case "${kind}" in *[!a-z0-9_-]*|"") printf '' ;; *) printf '%s' "${kind}" ;; esac
}
resources_report() {
    # منابع: RAM/CPU فقط خوانده می‌شود؛ کمبود شدید قبل از هر تغییری
    # متوقف می‌کند، کمبود خفیف فقط هشدار است. Round 18: the
    # effective ceiling is min(host, cgroup) -- inside LXC the
    # host numbers are fiction.
    local mem_kb="" cpus=""
    if [ -r "${ROOT}/proc/meminfo" ]; then
        mem_kb="$(awk '/^MemAvailable:/ {print $2}' "${ROOT}/proc/meminfo" 2>/dev/null || true)"
    fi
    local cg_mem_max="" cg_mem_avail="" cg_cpu_x100="" ckind=""
    read -r cg_mem_max cg_mem_avail cg_cpu_x100 <<EOF_CG
$(cgroup_limits)
EOF_CG
    [ "${cg_mem_max}" = "-" ] && cg_mem_max=""
    [ "${cg_mem_avail}" = "-" ] && cg_mem_avail=""
    [ "${cg_cpu_x100}" = "-" ] && cg_cpu_x100=""
    ckind="$(container_kind)"
    if [ -n "${ckind}" ]; then
        info "محیط کانتینر تشخیص داده شد: ${ckind}؛ سقف منابع از cgroup خوانده می‌شود، نه از هاست."
    fi
    local eff_kb="${mem_kb}"
    case "${cg_mem_avail}" in
        ''|*[!0-9]*) : ;;
        *)
            info "سقف حافظهٔ cgroup: $((cg_mem_max / 1024))MB (آزاد مؤثر: $((cg_mem_avail / 1024))MB)"
            case "${eff_kb}" in
                ''|*[!0-9]*) eff_kb="${cg_mem_avail}" ;;
                *) [ "${cg_mem_avail}" -lt "${eff_kb}" ] && eff_kb="${cg_mem_avail}" ;;
            esac
            # The unit cap above the container cap never binds;
            # the parent OOM killer does. Say so before install.
            local unit_kb=""
            unit_kb="$(memory_max_kb 2>/dev/null || true)"
            case "${unit_kb}" in
                ''|*[!0-9]*) : ;;
                *)
                    if [ "${unit_kb}" -gt "${cg_mem_max}" ]; then
                        warn "سقف حافظهٔ نود (${MEMORY_MAX}) از سقف cgroup کانتینر ($((cg_mem_max / 1024))MB) بیشتر است و عملاً سقف کانتینر حاکم است؛ برای رفتار قابل‌پیش‌بینی --memory-max را حداکثر $((cg_mem_max / 1024))M بدهید یا سقف کانتینر را بالا ببرید."
                    fi
                    ;;
            esac
            ;;
    esac
    case "${eff_kb}" in
        ""|*[!0-9]*) warn "RAM آزاد خوانده نشد." ;;
        *)
            info "RAM آزاد مؤثر: $((eff_kb / 1024))MB"
            if [ "${eff_kb}" -lt 262144 ]; then
                if preflight_existing_instance; then
                    warn "RAM آزاد مؤثر کمتر از 256MB است؛ چون این نصب مجدد نمونهٔ موجود است ادامه می‌دهیم (سرور شلوغ است و خود نود هم RAM گرفته)؛ اگر وسط کار کم آورد، rollback خودکار برمی‌گردد."
                else
                    die "RAM آزاد مؤثر کمتر از 256MB است (با احتساب سقف cgroup/LXC)؛ نصب متوقف شد و چیزی تغییر نکرد. سقف حافظهٔ کانتینر/سرور را بالا ببرید."
                fi
            fi
            if [ "${eff_kb}" -lt 524288 ]; then
                warn "RAM آزاد مؤثر کمتر از 512MB است؛ کنار پنل‌های دیگر ممکن است کند شود."
            fi
            ;;
    esac
    cpus="$(nproc 2>/dev/null || echo "")"
    case "${cpus}" in
        ""|*[!0-9]*) : ;;
        *) info "هستهٔ CPU: ${cpus}" ;;
    esac
    case "${cg_cpu_x100}" in
        ''|*[!0-9]*) : ;;
        *)
            info "سقف CPU مؤثر cgroup: $((cg_cpu_x100 / 100)).$(printf '%02d' $((cg_cpu_x100 % 100))) هسته"
            if [ "${cg_cpu_x100}" -lt 25 ]; then
                if preflight_existing_instance; then
                    warn "سقف CPU کانتینر کمتر از ۰٫۲۵ هسته است؛ نصب مجدد نمونهٔ موجود ادامه پیدا می‌کند ولی نود کند می‌شود."
                else
                    die "سقف CPU کانتینر (cgroup) کمتر از ۰٫۲۵ هسته است؛ نود روی آن قابل‌اتکا بالا نمی‌آید. سقف CPU کانتینر را بالا ببرید؛ نصب متوقف شد و چیزی تغییر نکرد."
                fi
            fi
            ;;
    esac
    if [ -r "${ROOT}/proc/loadavg" ]; then
        info "Load میانگین: $(cut -d' ' -f1-3 "${ROOT}/proc/loadavg" 2>/dev/null || true)"
    fi
}

disk_report() {
    local target="${ROOT}/opt"
    [ -d "${target}" ] || target="${ROOT:-/}"
    local avail_kb avail_mb
    avail_kb="$(df -Pk "${target}" 2>/dev/null | awk 'NR==2 {print $4}' || true)"
    case "${avail_kb}" in ""|*[!0-9]*) warn "فضای آزاد دیسک خوانده نشد."; return 0 ;; esac
    avail_mb=$((avail_kb / 1024))
    info "فضای آزاد دیسک: ${avail_mb}MB"
    if [ "${avail_mb}" -lt 512 ]; then
        if preflight_existing_instance; then
            warn "فضای آزاد دیسک کمتر از 512MB است؛ چون این نصب مجدد نمونهٔ موجود است ادامه می‌دهیم و فضای دقیق اسنپ‌شات قبل از هر تغییری جدا بررسی می‌شود."
        else
            die "فضای آزاد دیسک کمتر از 512MB است؛ نصب متوقف شد و چیزی تغییر نکرد."
        fi
    fi
    if [ "${avail_mb}" -lt 2048 ]; then
        warn "فضای آزاد دیسک کمتر از 2GB است؛ برای لاگ و بکاپ نمونه جا کم می‌آورید."
    fi
}

# پورت‌های واقعی همین نمونه از node.json موجود (round 14):
# preflight پورت‌های ثابت 53/80/443/853/8443 را چک می‌کرد، پس
# نمونهٔ کاستوم (allow_nonstandard_ports) یا روی پورت آزاد خودش
# تعارض الکی می‌گرفت یا تعارض پورت واقعی‌اش دیده نمی‌شد.
# خروجی: dns http https dot doh game_tls game_xmpp riot_rtm riot_patch
effective_ports() {
    local dns=53 http=80 https=443 dot=853 doh=8443
    local game_tls=5223 game_xmpp=5222 riot_rtm=2099 riot_patch=8393
    local cfg=""
    if [ -n "${NAME:-}" ]; then
        cfg="${ROOT}/opt/rmd-node-${NAME}/node.json"
    fi
    if [ -n "${cfg}" ] && [ -f "${cfg}" ] && [ ! -L "${cfg}" ]; then
        local kv k v
        while IFS= read -r kv; do
            k="${kv%%=*}"; v="${kv#*=}"
            case "${v}" in ''|*[!0-9-]*) continue ;; esac
            case "${k}" in
                dns_port) [ "${v}" -ge 1 ] && [ "${v}" -le 65535 ] && dns="${v}" ;;
                http_port) [ "${v}" -ge 1 ] && [ "${v}" -le 65535 ] && http="${v}" ;;
                https_port) [ "${v}" -ge 1 ] && [ "${v}" -le 65535 ] && https="${v}" ;;
                tls_dot_port) [ "${v}" -ge 1 ] && [ "${v}" -le 65535 ] && dot="${v}" ;;
                tls_doh_port) [ "${v}" -ge 1 ] && [ "${v}" -le 65535 ] && doh="${v}" ;;
                # Round 19: game ports follow the Go config
                # exactly — 0 means the DEFAULT port (not
                # disabled), negative means disabled, and an
                # out-of-range value falls back to the default
                # on rewrite. The old copy took 0 literally and
                # preflight skipped a listener the node was
                # about to bind.
                game_chat_tls_port)
                    if [ "${v}" -lt 0 ]; then game_tls=-1
                    elif [ "${v}" -ge 1 ] && [ "${v}" -le 65535 ]; then game_tls="${v}"
                    fi ;;
                game_chat_xmpp_port)
                    if [ "${v}" -lt 0 ]; then game_xmpp=-1
                    elif [ "${v}" -ge 1 ] && [ "${v}" -le 65535 ]; then game_xmpp="${v}"
                    fi ;;
                riot_rtm_port)
                    if [ "${v}" -lt 0 ]; then riot_rtm=-1
                    elif [ "${v}" -ge 1 ] && [ "${v}" -le 65535 ]; then riot_rtm="${v}"
                    fi ;;
                riot_patcher_port)
                    if [ "${v}" -lt 0 ]; then riot_patch=-1
                    elif [ "${v}" -ge 1 ] && [ "${v}" -le 65535 ]; then riot_patch="${v}"
                    fi ;;
            esac
        done <<EOF_PORTS
$(preserved_config_values "${cfg}" 2>/dev/null)
EOF_PORTS
    fi
    printf '%s %s %s %s %s %s %s %s %s' \
        "${dns}" "${http}" "${https}" "${dot}" "${doh}" \
        "${game_tls}" "${game_xmpp}" "${riot_rtm}" "${riot_patch}"
}

# preflight_dot_doh_will_run: will DoT/DoH actually bind after
# this install? Yes when openssl can generate the instance pair,
# when a custom tls cert/key pair in the existing config survives
# the rewrite (write_node_config keeps it with or without
# openssl — round 19: preflight used to skip DoT/DoH then and
# miss the conflict), or when the default instance pair already
# exists non-empty (ensure_node_certificate reuses it).
preflight_dot_doh_will_run() {
    command -v openssl >/dev/null 2>&1 && return 0
    [ -n "${NAME:-}" ] || return 1
    local inst_dir="${ROOT}/opt/rmd-node-${NAME}"
    local cfg="${inst_dir}/node.json"
    if [ -f "${cfg}" ] && [ ! -L "${cfg}" ]; then
        local kv k v tls_cert="" tls_key=""
        while IFS= read -r kv; do
            k="${kv%%=*}"; v="${kv#*=}"
            case "${k}" in
                tls_cert_file) tls_cert="${v}" ;;
                tls_key_file) tls_key="${v}" ;;
            esac
        done <<EOF_PF_TLS
$(preserved_config_values "${cfg}" 2>/dev/null)
EOF_PF_TLS
        if [ -n "${tls_cert}" ] && [ -n "${tls_key}" ]; then
            local cert_fs key_fs
            case "${tls_cert}" in
                /*) cert_fs="${ROOT}${tls_cert}" ;;
                *) cert_fs="${inst_dir}/${tls_cert}" ;;
            esac
            case "${tls_key}" in
                /*) key_fs="${ROOT}${tls_key}" ;;
                *) key_fs="${inst_dir}/${tls_key}" ;;
            esac
            if [ -f "${cert_fs}" ] && [ -f "${key_fs}" ]; then
                return 0
            fi
        fi
    fi
    [ -s "${inst_dir}/certs/node.crt" ] \
        && [ -s "${inst_dir}/certs/node.key" ]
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
            die "IP انتخابی ${BIND_IP} روی این سرور نیست و چیزی تغییر نکرد و کد مصرف نشد. بدون --ip اجرا کنید تا IP خودکار تشخیص داده شود؛ فقط پشت NAT، IP داخلی را با --ip و IP عمومی را با --public-ip بدهید و روی روتر/NAT پورت‌های $(nat_forward_text) را فوروارد کنید."
            ;;
    esac
    known_services_report
    resources_report
    disk_report
    collect_listeners

    CONFLICTS=0
    CONFLICT_REPORT=""
    local pf_dns pf_http pf_https pf_dot pf_doh pf_gtls pf_gxmpp pf_rtm pf_patch
    read -r pf_dns pf_http pf_https pf_dot pf_doh pf_gtls pf_gxmpp pf_rtm pf_patch \
        <<EOF_PF_PORTS
$(effective_ports)
EOF_PF_PORTS
    info "وضعیت پورت‌های لازم روی ${BIND_IP}:"
    check_port udp "${pf_dns}" "DNS"
    check_port tcp "${pf_dns}" "DNS"
    check_port tcp "${pf_http}" "HTTP"
    check_port tcp "${pf_https}" "HTTPS/SNI"
    if [ "${DISABLE_EXTRA}" = "1" ]; then
        info "  پورت‌های اضافه (${pf_dot}/${pf_doh}/${pf_gxmpp}/${pf_gtls}/${pf_rtm}/${pf_patch}/3478/3479/3480/8080) خاموش‌اند و گرفته نمی‌شوند."
    else
        if preflight_dot_doh_will_run; then
            check_port tcp "${pf_dot}" "DNS-over-TLS"
            check_port tcp "${pf_doh}" "DNS-over-HTTPS"
        else
            info "  openssl نیست و جفت سرتیفیکیت موجودی هم نیست؛ کلید/سرتیفیکیت ساخته نمی‌شود و DoT/DoH (${pf_dot}/${pf_doh}) خاموش می‌ماند، ولی اتصال و ${pf_dns}/${pf_http}/${pf_https} کار می‌کند."
        fi
        # -1 یعنی آن شنونده در کانفیگ کاستوم خاموش است.
        [ "${pf_gxmpp}" -ge 1 ] 2>/dev/null && check_port tcp "${pf_gxmpp}" "چت بازی"
        [ "${pf_gtls}" -ge 1 ] 2>/dev/null && check_port tcp "${pf_gtls}" "چت بازی TLS"
        [ "${pf_rtm}" -ge 1 ] 2>/dev/null && check_port tcp "${pf_rtm}" "بازی"
        [ "${pf_patch}" -ge 1 ] 2>/dev/null && check_port tcp "${pf_patch}" "بازی"
        # Round 71: PlayStation relay ports are best-effort.
        check_port_optional 3478 "پلی‌استیشن"
        check_port_optional 3479 "پلی‌استیشن"
        check_port_optional 3480 "پلی‌استیشن"
        check_port_optional 8080 "پلی‌استیشن"
    fi

    # نمونهٔ RMD دیگری روی همین IP (حتی اگر الان متوقف باشد) یعنی هنگام
    # روشن‌شدن روی 53/80/443 به هم می‌خورند؛ از همین حالا جلویش گرفته می‌شود.
    local iname imode iip
    while IFS="$(printf '\t')" read -r iname imode iip; do
        [ -n "${iname}" ] || continue
        [ "${iname}" = "${NAME}" ] && continue
        if [ "${iip}" = "${BIND_IP}" ]; then
            if [ -n "${ADD_TO_GATEWAY}" ] && [ "${iname}" = "${ADD_TO_GATEWAY}" ]; then
                info "gateway موجود «${iname}» روی ${BIND_IP} است؛ نود تازه با پنل و کد خودش اتصال جدا به همان درگاه مشترک می‌شود."
                continue
            fi
            CONFLICTS=$((CONFLICTS + 1))
            CONFLICT_REPORT="${CONFLICT_REPORT}
  - نمونهٔ RMD «${iname}» (حالت ${imode}) از قبل روی IP ${BIND_IP} ثبت شده است. روی یک IP فقط یک gateway می‌تواند 53/80/443 را بگیرد؛ نود تازه را با install و اسم و آدرس پنل و کد همان مشتری به‌عنوان اتصال جدا به همان gateway اضافه کنید (بدون --mode standalone)، یا IP جدا بدهید."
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
    # Round 18: exec-probed download dir (noexec/small-tmpfs
    # /tmp fallback to /var/tmp, /root).
    DL_DIR="$(pick_binary_download_dir || true)"
    [ -n "${DL_DIR}" ] || die "پوشهٔ قابل‌اجرا با فضای کافی برای دانلود باینری پیدا نشد (/tmp و /var/tmp و /root یا noexec‌اند یا پر). فضا آزاد کنید یا TMPDIR را به پوشه‌ای قابل‌اجرا با حداقل ۹۶MB فضای آزاد بدهید؛ چیزی تغییر نکرد."
    TMP_BIN="$(mktemp "${DL_DIR}/rmd-node-bin.XXXXXX")"
    if [ "${FAKE_ROOT}" = "1" ] && [ -n "${RMD_NODE_TEST_BINARY:-}" ]; then
        # فقط در fake root تست: باینری آزمایشی محلی. در حالت واقعی این مسیر
        # وجود ندارد و دانلود با checksum اجباری انجام می‌شود.
        cp -f "${RMD_NODE_TEST_BINARY}" "${TMP_BIN}" || die "باینری آزمایشی تست کپی نشد."
        chmod 0755 "${TMP_BIN}"
        return 0
    fi
    command -v curl >/dev/null 2>&1 || die "curl پیدا نشد؛ برای دانلود باینری لازم است (apt-get install curl) و نصب‌کننده خودش چیزی نصب نمی‌کند تا روی سرور مشترک تغییری ندهد."
    command -v sha256sum >/dev/null 2>&1 || die "sha256sum پیدا نشد (بستهٔ coreutils)؛ بدون بررسی checksum نصب نمی‌کنیم."
    # Round 13: download from the exact release this
    # installer shipped in. RELEASE_TAG is pinned by the
    # release workflow beside the checksums; when it is
    # empty (source tree), resolve the latest tag ONCE per
    # attempt via panel-version.json and fetch the binary
    # from that exact tag, retrying the whole resolve+
    # download consistently on a checksum mismatch (a
    # release published mid-download) -- the embedded
    # checksum is never weakened or re-read from the wire.
    local attempt=0 tag="" url="" actual=""
    while [ "${attempt}" -lt 3 ]; do
        attempt=$((attempt + 1))
        # Round 18 shared budget: under a panel reinstall the
        # applier passes RMD_NODE_INSTALLER_DEADLINE_EPOCH; every
        # attempt (resolve + curl retries) is capped by the time
        # left minus the 480s swap/health/join/rollback reserve,
        # so the applier never has to kill the installer
        # mid-swap. Manual runs keep a 900s per-attempt ceiling
        # instead of the old 3-retries-x-900s worst case.
        local dl_budget=900
        case "${RMD_NODE_INSTALLER_DEADLINE_EPOCH:-}" in
            ''|*[!0-9]*) : ;;
            *)
                dl_budget=$((RMD_NODE_INSTALLER_DEADLINE_EPOCH - $(date +%s) - 480))
                if [ "${dl_budget}" -lt 30 ]; then
                    die "بودجهٔ زمانی نصب مجدد برای دانلود باینری تمام شده است؛ نود فعلی دست‌نخورده ماند و چیزی جایگزین نشد. دوباره از پنل درخواست نصب مجدد بدهید."
                fi
                [ "${dl_budget}" -gt 900 ] && dl_budget=900
                ;;
        esac
        tag="${RELEASE_TAG}"
        if [ -z "${tag}" ]; then
            local version_json version
            version_json="$(mktemp "${DL_DIR}/rmd-version.XXXXXX")" || break
            if curl -fsSL --connect-timeout 15 \
                    --max-time "$([ "${dl_budget}" -lt 60 ] && echo "${dl_budget}" || echo 60)" \
                    --max-filesize 1048576 --proto '=https' --tlsv1.2 \
                    -o "${version_json}" \
                    "https://github.com/RMDxRambod/RMD-Panel/releases/latest/download/panel-version.json" 2>/dev/null; then
                version="$(sed -n 's/.*"version"[[:space:]]*:[[:space:]]*"\([0-9][0-9.]*\)".*/\1/p' "${version_json}" | head -n 1)"
                case "${version}" in
                    [0-9]*.[0-9]*.[0-9]*) tag="v${version}" ;;
                esac
            fi
            rm -f "${version_json}"
        fi
        case "${tag}" in
            v[0-9]*.[0-9]*.[0-9]*)
                url="https://github.com/RMDxRambod/RMD-Panel/releases/download/${tag}/rmd-panel-linux-${ARCH}" ;;
            *)
                url="${RELEASE_URL//\{arch\}/${ARCH}}" ;;
        esac
        info "در حال دانلود باینری نود (${ARCH}${tag:+، ریلیز ${tag}})…"
        # Round 47: resume (-C -) across retries/attempts so
        # a cut GitHub connection continues from disk bytes;
        # the pinned checksum still decides acceptance.
        if ! curl -fL -C - --proto '=https' --proto-redir '=https' --retry 5 --retry-connrefused --retry-max-time "${dl_budget}" \
                --connect-timeout 15 --max-time "${dl_budget}" \
                --max-filesize 268435456 \
                --speed-limit 1024 --speed-time 60 \
                --proto '=https' --tlsv1.2 \
                -o "${TMP_BIN}" "${url}"; then
            if [ -s "${TMP_BIN}" ] && \
                [ "$(sha256sum "${TMP_BIN}" | awk '{print $1}')" = "${RELEASE_SHA256}" ]; then
                actual="${RELEASE_SHA256}"
                break
            fi
            die "دانلود باینری ناموفق بود. اینترنت سرور را بررسی کنید؛ چیزی روی سرور تغییر نکرد."
        fi
        [ -s "${TMP_BIN}" ] || die "فایل دانلودشده خالی است؛ چیزی نصب نشد."
        actual="$(sha256sum "${TMP_BIN}" | awk '{print $1}')"
        [ "${actual}" = "${RELEASE_SHA256}" ] && break
        if [ "${attempt}" -lt 3 ]; then
            warn "checksum باینری با ریلیز این نصب‌کننده نمی‌خواند (ممکن است ریلیز تازه وسط دانلود منتشر شده باشد)؛ تلاش دوبارهٔ یکدست…"
            : > "${TMP_BIN}"
            sleep 2
        fi
    done
    if [ "${actual}" != "${RELEASE_SHA256}" ]; then
        die "checksum فایل دانلودشده با مقدار مورد انتظار یکی نیست؛ فایل نصب نشد و چیزی تغییر نکرد. دستور نصب را دوباره اجرا کنید تا نصب‌کننده و باینری از یک ریلیز بیایند."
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
# کانفیگ نود (node.json): panels[] با یک ورودی برای هر نود/مشتری —
# name، panel_url همان مشتری، data_dir و join_code_file خودش. هیچ
# credential یا کد خامی در کانفیگ نیست؛ کد فقط در join_code_file همان
# اتصال (0600) است و بعد از اتصال پاک می‌شود. panel_url سطح بالا وجود
# ندارد تا نود دوم به پنل مشتری اول نرود.
# مقادیر کاستوم شناخته‌شدهٔ node.json موجود (پورت‌ها، upstreams،
# heartbeat، cache، tls و…) تا بازنویسی کانفیگ هنگام install/update/
# join/uninstall آن‌ها را پاک نکند. خروجی key=value؛ اعتبارسنجی با
# مصرف‌کننده است.
preserved_config_values() { # preserved_config_values <path>
    [ -f "$1" ] || return 0
    json_split "$1" | awk '
        function trim(x) { gsub(/^[ \t]+|[ \t]+$/, "", x); return x }
        {
            line = trim($0)
            if (line == "[" || line == "{") { if (section != "") depth++; next }
            if (line == "]" || line == "}") {
                if (section != "") { depth--; if (depth <= 0) section = "" }
                next
            }
            if (section == "upstreams") {
                value = line
                gsub(/^"|"$/, "", value)
                if (value != "") print "upstream=" value
                next
            }
            if (!match(line, /^"[^"]+"[ \t]*:/)) next
            key = substr(line, 2, RLENGTH - 3)
            gsub(/[ \t]/, "", key)
            value = trim(substr(line, RLENGTH + 1))
            if (section == "" && (key == "panels" || key == "upstreams" || key == "tls")) {
                # The opening bracket is on this same line
                # ("panels": [), so depth starts at 1: with 0
                # the first panel object } cleared the
                # section and the second panel name/data_dir
                # leaked into the top-level preserved values
                # (round 9 identity health caught the drift).
                section = key; depth = 1; next
            }
            if (section == "panels") next
            gsub(/^"|"$/, "", value)
            if (section == "tls") {
                if (key == "cert_file" || key == "key_file" \
                    || key == "dot_port" || key == "doh_port") {
                    print "tls_" key "=" value
                }
                next
            }
            if (section != "") next
            if (key == "name" || key == "data_dir" || key == "log_file" \
                || key == "credential_file" || key == "dns_port" \
                || key == "http_port" || key == "https_port" \
                || key == "game_chat_tls_port" || key == "game_chat_xmpp_port" \
                || key == "riot_rtm_port" || key == "riot_patcher_port" \
                || key == "allow_nonstandard_ports" \
                || key == "transports_disabled" \
                || key == "heartbeat_interval_sec" || key == "cache_size" \
                || key == "secondary_bind_ip" \
                || key == "secondary_public_ip" \
                || key == "rate_limit_qps") {
                print key "=" value
            }
        }'
}

# The binary parses node.json with DisallowUnknownFields: an unknown
# key (newer binary's field, typo) makes the service refuse to start,
# and this installer's rewrite would silently DROP it. Refuse before
# any mutation instead of losing operator/future config. Invalid JSON
# likewise: load_panels would read it as "no panels" and the rewrite
# would erase every connection.
validate_node_config() { # validate_node_config <path>
    [ -f "$1" ] || return 0
    if command -v python3 >/dev/null 2>&1; then
        python3 - "$1" <<'PYEOF' || die "کانفیگ ${INST_DIR_REAL}/node.json خراب است یا کلید ناشناخته دارد؛ چیزی تغییر نکرد. کانفیگ را اصلاح کنید یا با نسخهٔ باینری هم‌نسخه‌اش کنید و دوباره اجرا کنید."
import json, sys
try:
    cfg = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception:
    raise SystemExit(1)
if not isinstance(cfg, dict):
    raise SystemExit(1)
top = {"instance_id","mode","name","panel_url","panels","bind_ip",
 "public_ip","secondary_bind_ip","secondary_public_ip",
 "domain","data_dir","log_file","credential_file","dns_port",
 "http_port","https_port","game_chat_tls_port","game_chat_xmpp_port",
 "riot_rtm_port","riot_patcher_port","allow_nonstandard_ports",
 "transports_disabled","upstreams",
 "heartbeat_interval_sec","cache_size","rate_limit_qps","tls"}
if set(cfg) - top:
    raise SystemExit(1)
panels = cfg.get("panels", [])
if not isinstance(panels, list):
    raise SystemExit(1)
for entry in panels:
    if not isinstance(entry, dict) or set(entry) - {"name","panel_url","data_dir","join_code_file"}:
        raise SystemExit(1)
tls = cfg.get("tls")
if tls is not None and (not isinstance(tls, dict)
        or set(tls) - {"cert_file","key_file","dot_port","doh_port"}):
    raise SystemExit(1)
PYEOF
        return 0
    fi
    # No python3: at least refuse unknown top-level keys (depth-1 scan).
    local unknown
    unknown="$(json_split "$1" | awk '
        function trim(x) { gsub(/^[ \t]+|[ \t]+$/, "", x); return x }
        {
            line = trim($0)
            if (line == "{" || line == "[") { depth++; next }
            if (line == "}" || line == "]") { depth--; next }
            if (depth != 1) next
            if (!match(line, /^"[^"]+"[ \t]*:/)) next
            key = substr(line, 2, RLENGTH - 3); gsub(/[ \t]/, "", key)
            if (key !~ /^(instance_id|mode|name|panel_url|panels|bind_ip|public_ip|secondary_bind_ip|secondary_public_ip|domain|data_dir|log_file|credential_file|dns_port|http_port|https_port|game_chat_tls_port|game_chat_xmpp_port|riot_rtm_port|riot_patcher_port|allow_nonstandard_ports|transports_disabled|upstreams|heartbeat_interval_sec|cache_size|rate_limit_qps|tls)$/)
                print key
        }')"
    [ -z "${unknown}" ] \
        || die "کانفیگ ${INST_DIR_REAL}/node.json کلید ناشناخته دارد (${unknown})؛ چیزی تغییر نکرد. کانفیگ را اصلاح کنید و دوباره اجرا کنید."
}

write_node_config() { # write_node_config <path>
    local path="$1"
    # Round 13: identity fields validated + every string
    # JSON-escaped below; the write is a unique mktemp
    # (O_EXCL) in the instance root + fsync + rename, never
    # the predictable "<path>.new" a planted symlink could
    # redirect root's write through.
    assert_instance_tree_safe
    validate_identity_fields
    validate_node_config "${path}"
    local mode="dedicated"
    if [ "${MODE}" = "gateway" ] || [ "${#PANEL_NAMES[@]}" -gt 1 ]; then
        mode="gateway"
    fi
    # پیش‌فرض‌ها؛ مقادیر کاستوم کانفیگ موجود رویشان می‌نشیند و حذف نمی‌شود.
    local cfg_name="${INST_NAME}" cfg_data_dir="${INST_DIR_REAL}/data"
    local cfg_log_file="${INST_DIR_REAL}/logs/node.log" cfg_credential=""
    local dns_port=53 http_port=80 https_port=443 heartbeat=30
    local game_tls=5223 game_xmpp=5222 riot_rtm=2099 riot_patch=8393
    local allow_nonstandard="" cache_size="" rate_limit="" transports_disabled=""
    local secondary_bind_ip="" secondary_public_ip=""
    local tls_cert="" tls_key="" tls_dot=853 tls_doh=8443
    local -a upstreams=()
    local kv k v
    while IFS= read -r kv; do
        k="${kv%%=*}"; v="${kv#*=}"
        case "${v}" in *'"'*|*'\'*) continue ;; esac
        case "${k}" in
            name) [ -n "${v}" ] && cfg_name="${v}" ;;
            data_dir) [ -n "${v}" ] && cfg_data_dir="${v}" ;;
            log_file) [ -n "${v}" ] && cfg_log_file="${v}" ;;
            credential_file) cfg_credential="${v}" ;;
            dns_port|http_port|https_port)
                case "${v}" in ''|*[!0-9]*) : ;;
                    *) if [ "${v}" -ge 1 ] && [ "${v}" -le 65535 ]; then
                           case "${k}" in
                               dns_port) dns_port="${v}" ;;
                               http_port) http_port="${v}" ;;
                               https_port) https_port="${v}" ;;
                           esac
                       fi ;;
                esac ;;
            game_chat_tls_port|game_chat_xmpp_port|riot_rtm_port|riot_patcher_port)
                case "${v}" in ''|*[!0-9-]*|-|*--*) : ;;
                    *) if [ "${v}" -ge -1 ] && [ "${v}" -le 65535 ]; then
                           case "${k}" in
                               game_chat_tls_port) game_tls="${v}" ;;
                               game_chat_xmpp_port) game_xmpp="${v}" ;;
                               riot_rtm_port) riot_rtm="${v}" ;;
                               riot_patcher_port) riot_patch="${v}" ;;
                           esac
                       fi ;;
                esac ;;
            heartbeat_interval_sec)
                case "${v}" in ''|*[!0-9]*|0) : ;; *) heartbeat="${v}" ;; esac ;;
            cache_size)
                case "${v}" in ''|*[!0-9]*) : ;;
                    *) cache_size="${v}"
                       # Round 13: no unbounded cache_size --
                       # it sizes per-tenant caches in RAM.
                       [ "${cache_size}" -gt 200000 ] && cache_size=200000 ;;
                esac ;;
            rate_limit_qps)
                case "${v}" in ''|*[!0-9-]*|-|*--*) : ;; *) rate_limit="${v}" ;; esac ;;
            allow_nonstandard_ports)
                case "${v}" in true|false) allow_nonstandard="${v}" ;; esac ;;
            transports_disabled)
                case "${v}" in true|false) transports_disabled="${v}" ;; esac ;;
            secondary_bind_ip) secondary_bind_ip="${v}" ;;
            secondary_public_ip) secondary_public_ip="${v}" ;;
            upstream)
                case "${v}" in
                    *[!A-Za-z0-9._:\[\]-]*) : ;;
                    *:*) upstreams+=("${v}") ;;
                esac ;;
            tls_cert_file) tls_cert="${v}" ;;
            tls_key_file) tls_key="${v}" ;;
            tls_dot_port)
                case "${v}" in ''|*[!0-9]*) : ;;
                    *) [ "${v}" -ge 1 ] && [ "${v}" -le 65535 ] && tls_dot="${v}" ;; esac ;;
            tls_doh_port)
                case "${v}" in ''|*[!0-9]*) : ;;
                    *) [ "${v}" -ge 1 ] && [ "${v}" -le 65535 ] && tls_doh="${v}" ;; esac ;;
        esac
    done <<EOF_PRESERVED
$(preserved_config_values "${path}")
EOF_PRESERVED
    require_nonreserved_config_path "data_dir" "${cfg_data_dir}" dir
    case "$(normalize_config_path "${cfg_data_dir}")" in
        "${INST_DIR_REAL}/data/panels/"*)
            die "کانفیگ ${INST_DIR_REAL}/node.json خراب است: data_dir (${cfg_data_dir}) داخل پوشهٔ مشترک اتصال‌ها (data/panels) است؛ چیزی تغییر نکرد." ;;
    esac
    cfg_data_dir="$(normalize_config_path "${cfg_data_dir}")"
    require_nonreserved_config_path "log_file" "${cfg_log_file}" file logs
    cfg_log_file="$(normalize_config_path "${cfg_log_file}")"
    if [ -n "${cfg_credential}" ]; then
        require_nonreserved_config_path "credential_file" \
            "${cfg_credential}" file
        cfg_credential="$(normalize_config_path "${cfg_credential}")"
    fi
    if [ -n "${tls_cert}" ] && [ -n "${tls_key}" ] \
        && [ -f "$(config_fs_path "${tls_cert}")" ] \
        && [ -f "$(config_fs_path "${tls_key}")" ]; then
        # An EXISTING custom pair must be contained (round 16);
        # a pair whose files are gone falls back to the
        # instance default below, as before (round 14).
        require_nonreserved_config_path "tls.cert_file" "${tls_cert}" file certs
        require_nonreserved_config_path "tls.key_file" "${tls_key}" file certs
        tls_cert="$(normalize_config_path "${tls_cert}")"
        tls_key="$(normalize_config_path "${tls_key}")"
    fi
    INST_CFG_DATA_DIR_REAL="${cfg_data_dir}"
    HEALTH_STATUS_FILE="$(config_fs_path "${cfg_data_dir}")/status.json"
    HEALTH_EXPECTED_NAME="${cfg_name}"
    if [ "${DISABLE_EXTRA}" = "1" ]; then
        game_tls=-1; game_xmpp=-1; riot_rtm=-1; riot_patch=-1
    fi
    local extra_block="" u
    [ -n "${cfg_credential}" ] && extra_block="${extra_block},
  \"credential_file\": \"$(json_escape "${cfg_credential}")\""
    [ -n "${allow_nonstandard}" ] && extra_block="${extra_block},
  \"allow_nonstandard_ports\": ${allow_nonstandard}"
    # Round 61: an operator-set transports_disabled in the
    # existing config survives rewrites (it was dropped when
    # game ports stayed enabled, silently re-enabling DoT/DoH).
    if [ "${DISABLE_EXTRA}" = "1" ] || [ "${transports_disabled}" = "true" ]; then
        extra_block="${extra_block},
  \"transports_disabled\": true"
    fi
    if [ "${#upstreams[@]}" -gt 0 ]; then
        extra_block="${extra_block},
  \"upstreams\": ["
        for u in "${upstreams[@]}"; do
            extra_block="${extra_block}\"${u}\", "
        done
        extra_block="${extra_block%, }]"
    fi
    [ -n "${cache_size}" ] && extra_block="${extra_block},
  \"cache_size\": ${cache_size}"
    [ -n "${rate_limit}" ] && extra_block="${extra_block},
  \"rate_limit_qps\": ${rate_limit}"
    # Round 22 secondary DNS address of this same host: preserved
    # across reinstall/update so the delivered pair does not
    # silently collapse back to a single address. Only a valid
    # IPv4 different from the primary bind/public survives.
    if valid_ipv4 "${secondary_bind_ip}" \
        && [ "${secondary_bind_ip}" != "${BIND_IP}" ]; then
        valid_ipv4 "${secondary_public_ip}" \
            || secondary_public_ip="${secondary_bind_ip}"
        if [ "${secondary_public_ip}" != "${PUBLIC_IP:-${BIND_IP}}" ]; then
            extra_block="${extra_block},
  \"secondary_bind_ip\": \"$(json_escape "${secondary_bind_ip}")\",
  \"secondary_public_ip\": \"$(json_escape "${secondary_public_ip}")\""
        fi
    elif valid_ipv4 "${secondary_public_ip}" \
        && [ "${secondary_public_ip}" != "${PUBLIC_IP:-${BIND_IP}}" ] \
        && [ "${secondary_public_ip}" != "${BIND_IP}" ]; then
        extra_block="${extra_block},
  \"secondary_bind_ip\": \"$(json_escape "${secondary_public_ip}")\",
  \"secondary_public_ip\": \"$(json_escape "${secondary_public_ip}")\""
    fi
    local tls_block=""
    if [ "${DISABLE_EXTRA}" != "1" ] && [ -n "${tls_cert}" ] && [ -n "${tls_key}" ] \
        && [ -f "$(config_fs_path "${tls_cert}")" ] \
        && [ -f "$(config_fs_path "${tls_key}")" ]; then
        # tls کاستوم اپراتور عیناً می‌ماند.
        tls_block=",
  \"tls\": {
    \"cert_file\": \"$(json_escape "${tls_cert}")\",
    \"key_file\": \"$(json_escape "${tls_key}")\",
    \"dot_port\": ${tls_dot},
    \"doh_port\": ${tls_doh}
  }"
    elif [ "${DISABLE_EXTRA}" != "1" ] && [ "${CERT_READY}" = "1" ]; then
        # Round 14: custom dot/doh ports survive even when
        # the cert pair falls back to the instance default
        # (the old shape rewrote them to 853/8443).
        tls_block=",
  \"tls\": {
    \"cert_file\": \"${INST_DIR_REAL}/certs/node.crt\",
    \"key_file\": \"${INST_DIR_REAL}/certs/node.key\",
    \"dot_port\": ${tls_dot},
    \"doh_port\": ${tls_doh}
  }"
    fi
    local domain_block=""
    [ -n "${DOMAIN}" ] && domain_block="
  \"domain\": \"$(json_escape "${DOMAIN}")\","
    local panels_block i
    if [ "${#PANEL_NAMES[@]}" -eq 0 ]; then
        panels_block='"panels": [],'
    else
        panels_block='"panels": ['
        for i in "${!PANEL_NAMES[@]}"; do
            panels_block="${panels_block}
    {
      \"name\": \"$(json_escape "${PANEL_NAMES[$i]}")\",
      \"panel_url\": \"$(json_escape "${PANEL_URLS[$i]}")\",
      \"data_dir\": \"$(json_escape "${PANEL_DATA_DIRS[$i]}")\",
      \"join_code_file\": \"$(json_escape "${PANEL_JOIN_FILES[$i]}")\"
    }"
            if [ "${i}" -lt $((${#PANEL_NAMES[@]} - 1)) ]; then
                panels_block="${panels_block},"
            fi
        done
        panels_block="${panels_block}
  ],"
    fi
    valid_name "${cfg_name}" || cfg_name="${INST_NAME}"
    local cfg_tmp
    cfg_tmp="$(mktemp "$(dirname "${path}")/.node.json.XXXXXX")" \
        || die "فایل موقت کانفیگ نود ساخته نشد؛ چیزی تغییر نکرد."
    cat > "${cfg_tmp}" <<EOF
{
  "instance_id": "$(json_escape "${INSTANCE_ID}")",
  "mode": "${mode}",
  "name": "$(json_escape "${cfg_name}")",
  ${panels_block}
  "bind_ip": "$(json_escape "${BIND_IP}")",
  "public_ip": "$(json_escape "${PUBLIC_IP:-${BIND_IP}}")",${domain_block}
  "data_dir": "$(json_escape "${cfg_data_dir}")",
  "log_file": "$(json_escape "${cfg_log_file}")",
  "dns_port": ${dns_port},
  "http_port": ${http_port},
  "https_port": ${https_port},
  "game_chat_tls_port": ${game_tls},
  "game_chat_xmpp_port": ${game_xmpp},
  "riot_rtm_port": ${riot_rtm},
  "riot_patcher_port": ${riot_patch},
  "heartbeat_interval_sec": ${heartbeat}${extra_block}${tls_block}
}
EOF
    chmod 0600 "${cfg_tmp}"
    chown "${INST_USER}:${INST_USER}" "${cfg_tmp}" 2>/dev/null || true
    fsync_path "${cfg_tmp}"
    mv -f "${cfg_tmp}" "${path}"
    fsync_path "$(dirname "${path}")"
}

# کلید و سرتیفیکیت خود نود همین‌جا ساخته می‌شود؛ نصاب هیچ سرتیفیکیتی وارد
# نمی‌کند. سرتیفیکیت خودامضاست (هویت نود برای DoT/DoH) و گواهی عمومی CA
# نیست. در نصب دوباره، جفت موجود حفظ می‌شود تا هویت نود عوض نشود.
# Existing pair is only reused when it is a real, matching, unexpired
# cert/key. A torn pair (crash between the two renames, hand-copied
# files, expired cert) used to be trusted on size alone and DoT/DoH
# then failed at runtime with CERT_READY=1 in the manifest.
node_certificate_pair_valid() {
    cert_pair_valid "${INST_CERT_FILE}" "${INST_KEY_FILE}" \
        && node_certificate_san_valid "${INST_CERT_FILE}"
}

# node_certificate_san_valid <cert>: the self-signed pair is
# only reused when its SAN still covers the CURRENT identity
# (round 15): after a domain/IP change the old pair was
# reused with the stale SAN, so DoT/DoH presented a
# certificate for the previous name/address. Requires
# IP:BIND_IP (and IP:PUBLIC_IP when different) and exactly
# DNS:DOMAIN when a domain is set, no DNS SAN when it is not.
node_certificate_san_valid() {
    command -v openssl >/dev/null 2>&1 || return 0
    local san_text
    san_text="$(openssl x509 -in "$1" -noout -ext subjectAltName 2>/dev/null || true)"
    if [ -z "${san_text}" ]; then
        san_text="$(openssl x509 -in "$1" -noout -text 2>/dev/null \
            | sed -n '/Subject Alternative Name/{n;p;}' || true)"
    fi
    # Normalize "IP Address:1.2.3.4, DNS:example.com" and
    # "IP:1.2.3.4" spellings to space-separated tokens.
    san_text="$(printf '%s' "${san_text}" \
        | sed 's/IP Address:/IP:/g' | tr ',' ' ' \
        | tr '[:upper:]' '[:lower:]' \
        | tr -s '[:space:]' ' ')"
    local domain_lc
    domain_lc="$(printf '%s' "${DOMAIN:-}" | tr '[:upper:]' '[:lower:]')"
    case " ${san_text} " in
        *" ip:${BIND_IP} "*) : ;;
        *) return 1 ;;
    esac
    if [ -n "${PUBLIC_IP:-}" ] && [ "${PUBLIC_IP}" != "${BIND_IP}" ]; then
        case " ${san_text} " in
            *" ip:${PUBLIC_IP} "*) : ;;
            *) return 1 ;;
        esac
    fi
    if [ -n "${domain_lc}" ]; then
        case " ${san_text} " in
            *" dns:${domain_lc} "*) : ;;
            *) return 1 ;;
        esac
    else
        case " ${san_text} " in
            *" dns:"*) return 1 ;;
        esac
    fi
    return 0
}

cert_pair_valid() { # cert_pair_valid <cert> <key>
    [ -f "$1" ] && [ ! -L "$1" ] && [ -f "$2" ] && [ ! -L "$2" ] \
        && [ -s "$1" ] && [ -s "$2" ] || return 1
    command -v openssl >/dev/null 2>&1 || return 0
    openssl x509 -in "$1" -noout -checkend 0 >/dev/null 2>&1 || return 1
    local cert_pub key_pub
    cert_pub="$(openssl x509 -in "$1" -pubkey -noout 2>/dev/null)" || return 1
    key_pub="$(openssl pkey -in "$2" -pubout 2>/dev/null)" || return 1
    [ -n "${cert_pub}" ] && [ "${cert_pub}" = "${key_pub}" ]
}

ensure_node_certificate() {
    # SAN/CN inputs validated before openssl sees them
    # (round 13): a tampered manifest domain/IP must not
    # inject extra SANs or subject fields.
    validate_identity_fields
    assert_instance_tree_safe
    CERT_READY=0
    if node_certificate_pair_valid; then
        chmod 0644 "${INST_CERT_FILE}"
        chmod 0600 "${INST_KEY_FILE}"
        chown "${INST_USER}:${INST_USER}" "${INST_CERT_FILE}" "${INST_KEY_FILE}" 2>/dev/null || true
        CERT_READY=1
        return 0
    fi
    if ! command -v openssl >/dev/null 2>&1; then
        # Keep whatever pair exists: deleting it here (the old
        # behaviour) left the node with no pair at all when
        # generation then proved impossible.
        warn "openssl پیدا نشد؛ کلید/سرتیفیکیت نود ساخته نشد و DoT/DoH خاموش می‌ماند. اتصال با کد و سرویس 53/80/443 بعد از تأیید مدیر کار می‌کند."
        return 0
    fi
    if [ -e "${INST_CERT_FILE}" ] || [ -e "${INST_KEY_FILE}" ]; then
        warn "جفت کلید/سرتیفیکیت موجود نود معتبر نیست (ناقص، ناهماهنگ، منقضی یا SAN آن با دامنه/IP فعلی نمی‌خواند)؛ جفت تازه ساخته می‌شود تا DoT/DoH با سرتیفیکیت خراب یا قدیمی بالا نیاید. جفت قبلی تا آماده‌شدن جفت تازه دست نمی‌خورد و در بکاپ rollback هست."
    fi
    local cn="${DOMAIN:-${INST_NAME}}"
    local san="IP:${BIND_IP}"
    if [ -n "${PUBLIC_IP:-}" ] && [ "${PUBLIC_IP}" != "${BIND_IP}" ]; then
        san="${san},IP:${PUBLIC_IP}"
    fi
    [ -n "${DOMAIN}" ] && san="${san},DNS:${DOMAIN}"
    local tmp_key tmp_cert
    tmp_key="$(mktemp "$(dirname "${INST_KEY_FILE}")/.node-key.XXXXXX")" || return 1
    tmp_cert="$(mktemp "$(dirname "${INST_CERT_FILE}")/.node-cert.XXXXXX")" \
        || { rm -f "${tmp_key}"; return 1; }
    if ! openssl req -x509 -newkey rsa:2048 -nodes \
            -keyout "${tmp_key}" -out "${tmp_cert}" -days 825 \
            -subj "/CN=${cn}" -addext "subjectAltName=${san}" >/dev/null 2>&1; then
        # openssl قدیمی‌تر بدون -addext: همان جفت بدون SAN ساخته می‌شود.
        rm -f "${tmp_key}" "${tmp_cert}"
        tmp_key="$(mktemp "$(dirname "${INST_KEY_FILE}")/.node-key.XXXXXX")" \
            || return 1
        tmp_cert="$(mktemp "$(dirname "${INST_CERT_FILE}")/.node-cert.XXXXXX")" \
            || { rm -f "${tmp_key}"; return 1; }
        openssl req -x509 -newkey rsa:2048 -nodes \
            -keyout "${tmp_key}" -out "${tmp_cert}" -days 825 \
            -subj "/CN=${cn}" >/dev/null 2>&1 \
            || { rm -f "${tmp_key}" "${tmp_cert}"; warn "ساخت کلید/سرتیفیکیت نود ناموفق بود؛ جفت قبلی دست‌نخورده ماند."; return 1; }
    fi
    chmod 0600 "${tmp_key}"
    chmod 0644 "${tmp_cert}"
    chown "${INST_USER}:${INST_USER}" "${tmp_key}" "${tmp_cert}" 2>/dev/null || true
    # Validate the NEW pair before it replaces anything; the old
    # pair stays in place (and in the rollback backup) until the
    # new one is proven and the service is healthy.
    if ! cert_pair_valid "${tmp_cert}" "${tmp_key}"; then
        rm -f "${tmp_key}" "${tmp_cert}"
        warn "جفت تازهٔ کلید/سرتیفیکیت معتبر نشد؛ جفت قبلی دست‌نخورده ماند."
        return 1
    fi
    mv -f "${tmp_key}" "${INST_KEY_FILE}"
    mv -f "${tmp_cert}" "${INST_CERT_FILE}"
    CERT_READY=1
    ok "کلید و سرتیفیکیت خود نود ساخته شد (بدون واردکردن دستی سرتیفیکیت)."
}

write_unit() { # write_unit <path>
    local path="$1"
    # Round 23: Go must know the cgroup quota. Without this it
    # sized GOMAXPROCS/GC for every host core under a 1-core
    # CPUQuota and thrashed. GOMEMLIMIT is ~80% of MemoryMax.
    local _cpu_num="${CPU_QUOTA%\%}" _gomaxprocs=1 _mem_kb="" _gomemlimit="614MiB"
    case "${_cpu_num}" in ''|*[!0-9]*) _cpu_num=100 ;; esac
    _gomaxprocs=$(( (10#${_cpu_num} + 99) / 100 ))
    [ "${_gomaxprocs}" -ge 1 ] || _gomaxprocs=1
    _mem_kb="$(memory_max_kb 2>/dev/null || true)"
    case "${_mem_kb}" in ''|*[!0-9]*) ;; *)
        _gomemlimit="$(( _mem_kb * 4 / 5 / 1024 ))MiB" ;;
    esac
    cat > "${path}" <<EOF
[Unit]
Description=RMD NODE ${INST_NAME} (${MODE}, bind ${BIND_IP}, outbound join, pending approval until enabled)
After=network.target network-online.target
Wants=network-online.target
# Round 21: no start-limit death. A transient boot bind failure
# (IP not up yet, port briefly held) must recover by itself;
# RestartSec backoff below bounds the crash loop instead.
StartLimitIntervalSec=0

[Service]
Type=simple
User=${INST_USER}
Group=${INST_USER}
WorkingDirectory=$(systemd_escape_path "${INST_DIR_REAL}")
EnvironmentFile=$(systemd_escape_path "${INST_ETC_REAL}/node.env")
Environment=WHITEPRIVATEDNS_UPDATE_CHECK=0
Environment=GOMAXPROCS=${_gomaxprocs}
Environment=GOMEMLIMIT=${_gomemlimit}
ExecStart=$(systemd_escape_path "${INST_DIR_REAL}/bin/rmd-node") node -config $(systemd_escape_path "${INST_DIR_REAL}/node.json")
Restart=on-failure
RestartSec=10s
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
ReadWritePaths=$(systemd_escape_path "${INST_DIR_REAL}")
ProtectHome=true
PrivateTmp=true
PrivateDevices=true

[Install]
WantedBy=multi-user.target
EOF
    chmod 0644 "${path}"
}

# آپدیت خودکار از پنل و نصب مجدد از داخل پنل: agent باینری staged را با
# checksum یا فایل درخواست نصب مجدد (reinstall-request.json) را در data
# آماده می‌کند؛ path unit همان نمونه تغییرشان را می‌بیند و oneshot root
# یک helper ریشه‌مالک (نه باینری نمونه) را اجرا می‌کند تا باینری staged
# هرگز با دسترسی root اجرا نشود؛ helper فقط همین نمونه را با health
# check و rollback آپدیت/نصب مجدد می‌کند. سرویس نود کاربر محدود است و
# خودش را با root جعلی نصب نمی‌کند؛ نصب مجدد واقعی را همین helper با
# نصاب رسمی اجرا می‌کند. نصاب دستی لازم نیست.
write_update_units() {
    local data_dir_real meta_real reinstall_req_real reinstall_proc_real firewall_req_real
    data_dir_real="$(instance_data_dir_real)"
    meta_real="${data_dir_real}/update-staged.json"
    reinstall_req_real="${data_dir_real}/reinstall-request.json"
    reinstall_proc_real="${data_dir_real}/reinstall-request.json.processing"
    firewall_req_real="${data_dir_real}/firewall-request.json"
    if [ -L "${INST_ETC}" ] || { [ -e "${INST_ETC}" ] && [ ! -d "${INST_ETC}" ]; }; then
        die "پوشهٔ etc نمونه symlink یا فایل است و استفاده نمی‌شود؛ چیزی تغییر نکرد."
    fi
    mkdir -p "${INST_ETC}"
    chmod 0750 "${INST_ETC}"
    chown root:root "${INST_ETC}" 2>/dev/null || true
    # Pin the installed binary's checksum in the root-only etc
    # dir. The helper verifies a copy against this record before
    # executing it as root; the Go applier updates the record
    # after a healthy update/rollback. Round 13: only a
    # proven root-owned binary path is pinned (a planted
    # fake must never become the pinned "trusted" binary),
    # and the record is written via unique mktemp + rename.
    if [ -f "${INST_DIR}/bin/rmd-node" ]; then
        local _pin_tmp
        if [ "${FAKE_ROOT}" != "1" ]; then
            local _d _owner
            for _d in "${INST_DIR}" "${INST_DIR}/bin" \
                      "${INST_DIR}/bin/rmd-node"; do
                [ ! -L "${_d}" ] \
                    || die "مسیر باینری نمونه symlink است؛ checksum آن ثبت نشد و چیزی تغییر نکرد."
                _owner="$(stat -c %u "${_d}" 2>/dev/null || echo x)"
                [ "${_owner}" = "0" ] \
                    || die "باینری نمونه یا پوشه‌اش مالک root نیست؛ checksum آن ثبت نشد. update نصب‌کننده را دوباره اجرا کنید."
            done
        fi
        _pin_tmp="$(mktemp "${INST_ETC}/.binary-sha.XXXXXX")" \
            || die "رکورد checksum باینری ساخته نشد؛ چیزی تغییر نکرد."
        sha256sum "${INST_DIR}/bin/rmd-node" | awk '{print $1}' \
            > "${_pin_tmp}"
        chmod 0600 "${_pin_tmp}"
        chown root:root "${_pin_tmp}" 2>/dev/null || true
        fsync_path "${_pin_tmp}"
        mv -f "${_pin_tmp}" "${INST_ETC}/binary.sha256"
        fsync_path "${INST_ETC}"
    fi
    local helper_tmp unit_tmp path_tmp
    helper_tmp="$(mktemp "${INST_ETC}/.apply-staged.XXXXXX")" \
        || die "helper آپدیت نود ساخته نشد؛ چیزی تغییر نکرد."
    cat > "${helper_tmp}" <<'HELPER'
#!/bin/bash
# Root-owned staged-update / panel-reinstall applier for one RMD
# node instance. All logic (update expiry, anti-downgrade,
# checksum, ELF, health, rollback; reinstall request claim,
# official-installer download, outcome record) lives in the Go
# binary's apply-staged-update / apply-reinstall-request
# commands — this helper only verifies the CURRENT installed
# binary against the root-owned checksum record, copies it into
# this root-only directory and executes the copy as root. The
# staged binary itself only ever runs as the instance service
# user after the swap+restart, and a panel reinstall request
# file is data for the verified binary, never code root runs.
set -u
DIR=__DIR__
ETC=__ETC__
UNIT=__UNIT__
META=__META__
REINSTALL_REQ=__REINSTALL_REQ__
REINSTALL_PROC=__REINSTALL_PROC__
FIREWALL_REQ=__FIREWALL_REQ__
BIN="${DIR}/bin/rmd-node"
RECORD="${ETC}/binary.sha256"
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
secure_lock_open 9 "/run/lock/rmd-node-__NAME__.lock" root || {
    echo "staged update: instance lock file is unsafe (symlink, wrong owner/permissions or unwritable); refusing to continue without a lock" >&2
    exit 1
}
flock -w 240 9 || exit 1
# Panel reinstall wins over a staged update when both wait: the
# reinstall installs the latest binary anyway, and its applier
# queues the update unit afterwards for anything still staged.
MODE=firewall
# Round 17: ANY request/processing entry (symlink, FIFO, corrupt
# file) goes to the Go applier, which parks it as .bad with an
# honest result when it can. The old regular-file-only gate left
# a planted symlink in place while the .path unit's PathExists
# re-ran this helper in a tight loop forever.
if [ -e "${REINSTALL_REQ}" ] || [ -L "${REINSTALL_REQ}" ] \
    || [ -e "${REINSTALL_PROC}" ] || [ -L "${REINSTALL_PROC}" ]; then
    MODE=reinstall
elif [ -f "${META}" ]; then
    MODE=update
fi
# Round 24: with nothing staged (helper boot, or the daemon's
# firewall-request.json after DoH/DoT was enabled in a panel)
# MODE stays firewall: the verified binary opens exactly the
# node's inbound rules (plain 53, relay 80/443 + enabled game
# ports, DoT/DoH 853/8443; round 48) and removes the request.
# Round 13: root executes a copy of BIN only when the whole
# path is proven root-owned (instance root, bin/, file; no
# symlinks). The daemon user owns data/ but must never be
# able to rename bin/ aside and plant the binary root runs.
for _p in "${DIR}" "${DIR}/bin" "${BIN}" "${ETC}" "${RECORD}"; do
    if [ -L "${_p}" ] || [ "$(stat -c %u "${_p}" 2>/dev/null || echo x)" != "0" ]; then
        echo "staged update: binary path is not proven root-owned; refusing to execute it as root. Re-run the node installer update." >&2
        exit 1
    fi
done
want="$(sed -n '1p' "${RECORD}" 2>/dev/null | tr -d '[:space:]')"
# Round 14: the applier pins "pending:<new sha>" on line 2
# BEFORE swapping the binary. A power cut after the swap
# but before the health verdict therefore still lets this
# helper run the Go health/rollback decision instead of
# refusing the new binary against the old record forever.
pending="$(sed -n '2p' "${RECORD}" 2>/dev/null | tr -d '[:space:]')"
case "${pending}" in
    pending:*) pending="${pending#pending:}" ;;
    "") : ;;
    *) echo "staged update: binary checksum record invalid; nothing changed." >&2; exit 1 ;;
esac
case "${want}" in
    *[!0-9a-f]*|"")
        echo "staged update: binary checksum record missing/invalid; re-run the node installer update once to re-pin it. Nothing changed." >&2
        exit 1 ;;
esac
[ "${#want}" -eq 64 ] || { echo "staged update: binary checksum record invalid; nothing changed." >&2; exit 1; }
if [ -n "${pending}" ]; then
    case "${pending}" in *[!0-9a-f]*) echo "staged update: binary checksum record invalid; nothing changed." >&2; exit 1 ;; esac
    [ "${#pending}" -eq 64 ] || { echo "staged update: binary checksum record invalid; nothing changed." >&2; exit 1; }
fi
tmp="$(mktemp "${ETC}/.apply-bin.XXXXXX")" || exit 1
trap 'rm -f "${tmp}"' EXIT
cp -f "${BIN}" "${tmp}" || exit 1
chmod 0755 "${tmp}"
got="$(sha256sum "${tmp}" | awk '{print $1}')"
if [ "${got}" != "${want}" ] && [ "${got}" != "${pending}" ]; then
    echo "staged update: installed binary does not match the root checksum record; refusing to execute it as root. Re-run the node installer update to reinstall and re-pin." >&2
    exit 1
fi
mv -f "${tmp}" "${ETC}/.apply-bin"
trap - EXIT
if [ "${MODE}" = "firewall" ]; then
    rm -f "${FIREWALL_REQ}" 2>/dev/null || true
    exec env RMD_NODE_LOCK_HELD=1 \
        RMD_NODE_BINARY_PATH="${BIN}" \
        RMD_NODE_BINARY_SHA_RECORD="${RECORD}" \
        "${ETC}/.apply-bin" node ensure-firewall \
        -config "${DIR}/node.json"
fi
if [ "${MODE}" = "reinstall" ]; then
    exec env RMD_NODE_LOCK_HELD=1 \
        RMD_NODE_BINARY_PATH="${BIN}" \
        RMD_NODE_BINARY_SHA_RECORD="${RECORD}" \
        "${ETC}/.apply-bin" node apply-reinstall-request \
        -config "${DIR}/node.json" -unit "${UNIT}"
fi
exec env RMD_NODE_LOCK_HELD=1 \
    RMD_NODE_BINARY_PATH="${BIN}" \
    RMD_NODE_BINARY_SHA_RECORD="${RECORD}" \
    "${ETC}/.apply-bin" node apply-staged-update \
    -config "${DIR}/node.json" -unit "${UNIT}"
HELPER
    # Substitute shell-quoted (%q) values literally (round
    # 11): a custom data_dir containing $(...), backticks,
    # quotes or sed metacharacters (&, |) used to land inside
    # double quotes in this ROOT helper and execute on the
    # next staged update. %q makes it inert data; the awk
    # replacement needs no python3 and treats the value as
    # opaque bytes. ONE pass for all placeholders (round 12):
    # sequential passes rescanned inserted values, so a
    # data_dir containing __DIR__/__NAME__ had its META path
    # rewritten by the later substitutions.
    replace_placeholders "${helper_tmp}" \
        "__REINSTALL_REQ__" "$(printf '%q' "${reinstall_req_real}")" \
        "__REINSTALL_PROC__" "$(printf '%q' "${reinstall_proc_real}")" \
        "__FIREWALL_REQ__" "$(printf '%q' "${firewall_req_real}")" \
        "__META__" "$(printf '%q' "${meta_real}")" \
        "__DIR__" "$(printf '%q' "${INST_DIR_REAL}")" \
        "__ETC__" "$(printf '%q' "${INST_ETC_REAL}")" \
        "__UNIT__" "$(printf '%q' "${INST_UNIT}")" \
        "__NAME__" "${INST_NAME}" \
        || die "helper آپدیت نود ساخته نشد؛ چیزی تغییر نکرد."
    chmod 0755 "${helper_tmp}"
    chown root:root "${helper_tmp}" 2>/dev/null || true
    fsync_path "${helper_tmp}"
    mv -f "${helper_tmp}" "${INST_UPDATE_HELPER}"
    fsync_path "${INST_ETC}"
    # /run/lock in ReadWritePaths (round 15): the helper takes
    # the shared per-instance flock there; under
    # ProtectSystem=strict without it the lock open failed and
    # every staged update exited before applying anything. The
    # extra paths are exactly what the official installer child
    # of a panel reinstall writes (this instance's units, the rmd
    # CLI, the instance system user); nothing else is writable.
    # /run/ufw.lock in ReadWritePaths (round 41): ufw takes its
    # own lock there; without it every ufw call in the helper
    # failed "read-only file system" and the panel kept warning
    # about a broken ufw while iptables had the ports open.
    # Round 48: /run is tmpfs, so after a reboot neither
    # /run/ufw.lock nor /run/xtables.lock exists yet; the "-"
    # prefix then makes systemd IGNORE those ReadWritePaths
    # entries, /run itself stays read-only inside the sandbox,
    # and ufw/iptables cannot create their lock files — the
    # round-41 failure returned after every reboot until some
    # unsandboxed run created them. ExecStartPre with the "+"
    # prefix runs unsandboxed (full privileges, no mount
    # namespace) before the main process namespace is set up,
    # so it creates both lock files in the real /run first;
    # ReadWritePaths then binds the existing files writable.
    # ": >>file" creates without truncating and only root can
    # plant anything in /run (root-owned, not world-writable),
    # so no symlink race is opened. A creation failure fails
    # the helper honestly instead of a confusing ufw error.
    # TimeoutStartSec=2400 (rounds 16-18): worst case is flock
    # wait 240s + installer+SHA256SUMS download 180s (one
    # deadline, counted in the same budget) + reinstall run
    # 1500s (the installer's own binary download shares that
    # budget via a deadline, round 18) + TERM rollback grace
    # 360s + staged-update queue 15s + tail. TimeoutStopSec=660
    # pays for the installer's TERM-trap rollback when systemd
    # stops the unit, so a mid-swap reinstall is never SIGKILLed
    # before it can restore the running set.
    # StartLimit (round 17): a permanently failing helper (bad
    # checksum record, unsafe lock, unparkable request) must not
    # hot-loop on the .path unit's PathExists; 10 starts per
    # 10 minutes bounds it while legitimate update+reinstall
    # sequences stay well under the burst.
    unit_tmp="$(mktemp "$(dirname "${INST_UPDATE_UNIT_FILE}")/.unit.XXXXXX")" \
        || die "یونیت آپدیت نود ساخته نشد؛ چیزی تغییر نکرد."
    cat > "${unit_tmp}" <<EOF
[Unit]
Description=RMD NODE ${INST_NAME} automatic staged update / panel reinstall
After=network.target
StartLimitIntervalSec=600
StartLimitBurst=10

[Service]
Type=oneshot
ExecStartPre=+/bin/sh -c ': >>/run/ufw.lock && : >>/run/xtables.lock'
ExecStart=/bin/bash $(systemd_escape_path "${INST_UPDATE_HELPER_REAL}")
TimeoutStartSec=2400s
TimeoutStopSec=660s
SyslogIdentifier=rmd-node-${INST_NAME}-update
ProtectSystem=strict
ReadWritePaths=$(systemd_escape_path "${INST_DIR_REAL}") $(systemd_escape_path "${INST_ETC_REAL}") /run/lock /etc/systemd/system -/usr/local/bin -/etc/passwd -/etc/group -/etc/shadow -/etc/gshadow -/etc/ufw -/etc/firewalld -/run/dbus -/run/xtables.lock -/run/ufw.lock
ProtectHome=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
EOF
    chmod 0644 "${unit_tmp}"
    fsync_path "${unit_tmp}"
    mv -f "${unit_tmp}" "${INST_UPDATE_UNIT_FILE}"
    # PathExists (not only PathChanged): a staged update left by
    # a power cut or a failed helper run is applied when the
    # watcher starts at boot, not only on the next change. The
    # update service is also enabled for boot as a second check;
    # the Go applier's lock + expiry/anti-downgrade make a
    # duplicate run harmless.
    path_tmp="$(mktemp "$(dirname "${INST_UPDATE_PATH_FILE}")/.path.XXXXXX")" \
        || die "یونیت watcher آپدیت نود ساخته نشد؛ چیزی تغییر نکرد."
    cat > "${path_tmp}" <<EOF
[Unit]
Description=RMD NODE ${INST_NAME} staged update / panel reinstall watcher

[Path]
PathExists=$(systemd_escape_path "${meta_real}")
PathChanged=$(systemd_escape_path "${meta_real}")
PathExists=$(systemd_escape_path "${reinstall_req_real}")
PathChanged=$(systemd_escape_path "${reinstall_req_real}")
PathExists=$(systemd_escape_path "${reinstall_proc_real}")
PathExists=$(systemd_escape_path "${firewall_req_real}")
PathChanged=$(systemd_escape_path "${firewall_req_real}")
Unit=${INST_UPDATE_UNIT}

[Install]
WantedBy=multi-user.target
EOF
    chmod 0644 "${path_tmp}"
    fsync_path "${path_tmp}"
    mv -f "${path_tmp}" "${INST_UPDATE_PATH_FILE}"
}

write_manifest() {
    assert_instance_tree_safe
    validate_identity_fields
    local manifest_tmp
    manifest_tmp="$(mktemp "${INST_DIR}/.manifest.XXXXXX")" \
        || die "فایل موقت manifest ساخته نشد؛ چیزی تغییر نکرد."
    cat > "${manifest_tmp}" <<EOF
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
    chmod 0644 "${manifest_tmp}"
    chown root:root "${manifest_tmp}" 2>/dev/null || true
    fsync_path "${manifest_tmp}"
    mv -f "${manifest_tmp}" "${INST_MANIFEST}"
    fsync_path "${INST_DIR}"
    # نشان keep-data اینجا پاک نمی‌شود: manifest تازه هنوز ثابت نکرده
    # نصب موفق است. نشان فقط بعد از موفقیت کامل نصب (daemon-reload و
    # restart/سلامت) در cmd_install پاک می‌شود تا اگر وسط راه شکست
    # خورد، rollback بتواند نمونه را به همان حالت keep-data برگرداند
    # و نمونهٔ شبح (manifest/یونیت بدون سرویس) نماند.
}

# env نمونه دیگر کد اتصال نگه نمی‌دارد: کد هر مشتری فقط در
# join_code_file همان اتصال است. env فقط برای سازگاری unit می‌ماند و کد
# قدیمیِ مانده در آن، هنگام مهاجرت به join-code همان اتصال منتقل و از
# env پاک می‌شود تا یک کد دوبار مصرف نشود.
ensure_env_file() {
    if [ -L "${INST_ETC}" ] || [ -L "${INST_ENV_FILE}" ]; then
        die "پوشه یا فایل env نمونه symlink است و استفاده نمی‌شود؛ چیزی تغییر نکرد."
    fi
    mkdir -p "${INST_ETC}"
    chmod 0750 "${INST_ETC}"
    chown root:root "${INST_ETC}" 2>/dev/null || true
    if [ ! -f "${INST_ENV_FILE}" ]; then
        local env_tmp
        env_tmp="$(mktemp "${INST_ETC}/.node-env.XXXXXX")" \
            || die "فایل env نمونه ساخته نشد؛ چیزی تغییر نکرد."
        printf '# RMD node environment; join codes live in each panel join_code_file.\n' > "${env_tmp}"
        chmod 0600 "${env_tmp}"
        chown root:root "${env_tmp}" 2>/dev/null || true
        mv -f "${env_tmp}" "${INST_ENV_FILE}"
    fi
    chmod 0600 "${INST_ENV_FILE}"
    chown root:root "${INST_ENV_FILE}" 2>/dev/null || true
}

legacy_env_join_code() {
    [ -f "${INST_ENV_FILE}" ] || return 0
    sed -n 's/^WPDNS_NODE_JOIN_CODE=//p' "${INST_ENV_FILE}" | head -n 1 | tr -d '[:space:]'
}

scrub_join_code_env() {
    [ -f "${INST_ENV_FILE}" ] || return 0
    local tmp
    tmp="$(mktemp "${INST_ETC}/.node-env.XXXXXX")" || return 1
    grep -Ev '^(WPDNS_NODE_JOIN_CODE|RMD_NODE_JOIN_CODE|RMD_NODE_JOIN_TOKEN|[A-Z_]*ACTIVATION_KEY)=' \
        "${INST_ENV_FILE}" > "${tmp}" || true
    if [ ! -s "${tmp}" ]; then
        printf '# RMD node environment; join codes live in each panel join_code_file.\n' > "${tmp}"
    fi
    chmod 0600 "${tmp}"
    chown root:root "${tmp}" 2>/dev/null || true
    mv -f "${tmp}" "${INST_ENV_FILE}"
    chmod 0600 "${INST_ENV_FILE}"
}

# کد اتصال نباید در بکاپ‌ها بماند: کپی join-code و کد قدیمیِ داخل
# node.env/node.json فقط تا پایان همان عملیات (برای rollback) لازم است؛
# بعد از موفقیت یا برگشت، از همهٔ بکاپ‌های همین نمونه scrub می‌شود.
# آرگومان اختیاری: پوشهٔ بکاپ جاری که هنوز برای rollback لازم است و
# فعلاً دست نمی‌خورد (بکاپ‌های قدیمی‌تر همان اول scrub می‌شوند).
# Copy with byte validation + rename: a copy truncated by a full
# disk must never become the backup a rollback restores over a
# healthy config. Returns nonzero on any failure.
# fsync a file or directory (bash has no fsync builtin):
# python3 when present, else GNU sync on the path (round 18 --
# a node without python3 used to get no durability at all).
# Best-effort for renames/backups; fsync_archive below is the
# strict variant for archive-before-delete.
fsync_path() { # fsync_path <path>
    if command -v python3 >/dev/null 2>&1; then
        python3 -c 'import os,sys
fd=os.open(sys.argv[1], os.O_RDONLY)
try: os.fsync(fd)
finally: os.close(fd)' "$1" 2>/dev/null && return 0
    fi
    sync "$1" 2>/dev/null || true
}
# fsync_archive <file> (round 18): strict fsync of the archive
# file AND its parent directory. The pre-delete archive is the
# only copy once the instance tree is gone; a page-cache-only
# archive can vanish in the same power cut. Non-zero when
# durability cannot be proven -- callers delete nothing then.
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
# fsync_tree <dir> (round 18): fsync every file and directory
# in a snapshot tree, strictly. The COMPLETE marker fsync alone
# never flushed the copied data files beside it.
fsync_tree() {
    if command -v python3 >/dev/null 2>&1; then
        python3 -c 'import os,sys
root=sys.argv[1]
for dirpath,dirnames,filenames in os.walk(root):
    for name in filenames:
        fd=os.open(os.path.join(dirpath,name), os.O_RDONLY)
        try: os.fsync(fd)
        finally: os.close(fd)
    fd=os.open(dirpath, os.O_RDONLY)
    try: os.fsync(fd)
    finally: os.close(fd)' "$1" 2>/dev/null && return 0
    fi
    sync "$1" 2>/dev/null
}
# pick_binary_download_dir (round 18): print a directory the
# downloaded binary can really be executed from, with room for
# it. /tmp is noexec on hardened hosts (the -version probe then
# dies as a fake wrong-arch) and a small tmpfs on others.
# Candidates: explicit TMPDIR (operator choice), then
# ${ROOT}/tmp, ${ROOT}/var/tmp, ${ROOT}/root; non-tmpfs is
# preferred over tmpfs. Usable = writable, exec probe runs,
# >=96MB free.
pick_binary_download_dir() {
    local cand probe free_kb fstype tmpfs_fallback=""
    for cand in ${TMPDIR:+"${TMPDIR}"} "${ROOT}/tmp" \
            "${ROOT}/var/tmp" "${ROOT}/root"; do
        [ -d "${cand}" ] && [ -w "${cand}" ] || continue
        probe="$(mktemp "${cand}/.rmd-exec-probe.XXXXXX" 2>/dev/null || true)"
        [ -n "${probe}" ] || continue
        printf '#!/bin/sh\nexit 0\n' > "${probe}" 2>/dev/null \
            || { rm -f "${probe}"; continue; }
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

# The backups directory itself must be a real directory inside
# the instance (round 9): a planted backups symlink sent the
# snapshot (config/env/join code/key) outside the instance and
# scrub/prune then truncated/rm -rf'd files out there.
ensure_backups_dir() {
    if [ -L "${INST_DIR}/backups" ] \
        || { [ -e "${INST_DIR}/backups" ] \
             && [ ! -d "${INST_DIR}/backups" ]; }; then
        die "پوشهٔ بکاپ نمونه (${INST_DIR_REAL}/backups) symlink یا فایل است و استفاده نمی‌شود؛ چیزی تغییر نکرد. آن را دستی بررسی و حذف کنید و دوباره اجرا کنید."
    fi
    mkdir -p "${INST_DIR}/backups"
    if [ -L "${INST_DIR}/backups" ] || [ ! -d "${INST_DIR}/backups" ]; then
        die "پوشهٔ بکاپ نمونه ساخته نشد؛ چیزی تغییر نکرد."
    fi
    chmod 0700 "${INST_DIR}/backups"
    chown root:root "${INST_DIR}/backups" 2>/dev/null || true
}
backups_dir_safe() {
    [ -d "${INST_DIR}/backups" ] && [ ! -L "${INST_DIR}/backups" ]
}

backup_copy_validated() { # backup_copy_validated <src> <dst> <mode>
    # Separate local statements: expansions in one `local a=.. b=$a`
    # line happen before any assignment, so ${dst} was unbound
    # under set -u and every validated copy crashed.
    local src="$1"
    local dst="$2"
    local mode="$3"
    local tmp
    tmp="$(mktemp "$(dirname "${dst}")/.backup-copy.XXXXXX")" || return 1
    cp -f "${src}" "${tmp}" || { rm -f "${tmp}"; return 1; }
    cmp -s "${src}" "${tmp}" || { rm -f "${tmp}"; return 1; }
    chmod "${mode}" "${tmp}" || { rm -f "${tmp}"; return 1; }
    fsync_path "${tmp}"
    mv -f "${tmp}" "${dst}" || return 1
    fsync_path "$(dirname "${dst}")"
}

# A backup is built in a .tmp-$$ sibling directory and only
# renamed to its final name (with a COMPLETE marker written
# last) once every copy validated. Rollback refuses a backup
# without the marker, and the transaction is armed with the
# backup only after backup_finish — an interrupt or full disk
# mid-snapshot can no longer restore a partial backup.
backup_begin() { # backup_begin <final-dir> -> BACKUP_TMP_DIR
    ensure_backups_dir
    BACKUP_TMP_DIR="$(mktemp -d "${INST_DIR}/backups/.snapshot.XXXXXX")" \
        || die "پوشهٔ موقت بکاپ ساخته نشد؛ چیزی تغییر نکرد."
    chmod 0700 "${BACKUP_TMP_DIR}"
}
backup_finish() { # backup_finish <final-dir>
    printf 'complete\n' > "${BACKUP_TMP_DIR}/COMPLETE"
    chmod 0600 "${BACKUP_TMP_DIR}/COMPLETE"
    fsync_path "${BACKUP_TMP_DIR}/COMPLETE"
    fsync_path "${BACKUP_TMP_DIR}"
    if [ -L "$1" ]; then rm -f "$1"; else rm -rf "$1"; fi
    mv -f "${BACKUP_TMP_DIR}" "$1" || return 1
    fsync_path "$(dirname "$1")"
}

# Round 14: a COMPLETE reinstall data snapshot left by a
# power cut is a recovery set, not scrub trash. The old
# scrub deleted it on the next run -- exactly when the
# operator came back to recover. Preserve it under the
# recovery name (never pruned) and say where it is.
preserve_reinstall_snapshot() { # preserve_reinstall_snapshot <dir>
    local recovery="${INST_DIR}/backups/pre-reinstall-recovery-$(date +%Y%m%d-%H%M%S)-$$"
    if mv -f "$1" "${recovery}" 2>/dev/null; then
        warn "اسنپ‌شات کامل دادهٔ نصب مجددِ ناتمام (قطع برق/کشتن پروسه) برای بازیابی نگه داشته شد: ${INST_DIR_REAL}/backups/$(basename "${recovery}") — آن را جایی ارسال نکنید؛ دادهٔ فعلی دست نخورد."
    else
        warn "اسنپ‌شات کامل دادهٔ نصب مجددِ ناتمام سر جایش ماند: ${INST_DIR_REAL}/backups/$(basename "$1") — آن را جایی ارسال نکنید."
    fi
}

# Round 14: data dirs moved aside by an interrupted
# reinstall rollback (<target>.reinstall-rollback-<pid>).
# If the target itself is missing, the aside IS the data:
# put it back. If both exist, preserve the aside under a
# recovery name instead of leaving/deleting it silently.
recover_reinstall_asides() {
    [ -d "${INST_DIR}" ] && [ ! -L "${INST_DIR}" ] || return 0
    local aside target
    while IFS= read -r aside; do
        [ -n "${aside}" ] && [ -d "${aside}" ] && [ ! -L "${aside}" ] || continue
        case "${aside}" in *.recovery-*) continue ;; esac
        target="${aside%%.reinstall-rollback-*}"
        case "${target}" in "${INST_DIR}/"*) : ;; *) continue ;; esac
        if [ ! -e "${target}" ] && [ ! -L "${target}" ]; then
            if mv -f "${aside}" "${target}" 2>/dev/null; then
                warn "پوشهٔ دادهٔ کنارگذاشته‌شدهٔ نصب مجددِ ناتمام به جایش برگشت: ${target#${ROOT}}"
            else
                warn "پوشهٔ دادهٔ کنارگذاشته‌شدهٔ نصب مجدد برگردانده نشد و سر جایش ماند: ${aside#${ROOT}} — دستی بررسی کنید."
            fi
        else
            local kept="${aside}.recovery-$(date +%Y%m%d-%H%M%S)-$$"
            if mv -f "${aside}" "${kept}" 2>/dev/null; then
                warn "پوشهٔ دادهٔ کنارگذاشته‌شدهٔ نصب مجددِ ناتمام برای بررسی دستی نگه داشته شد: ${kept#${ROOT}} — آن را جایی ارسال نکنید."
            fi
        fi
    done <<EOF_ASIDES
$(find "${INST_DIR}" -maxdepth 4 -type d -name '*.reinstall-rollback-*' 2>/dev/null)
EOF_ASIDES
    return 0
}

scrub_backups_join_codes() { # scrub_backups_join_codes [except-backup-dir]
    local except_dir="${1:-}" d f tmp
    if [ -L "${INST_DIR}/backups" ]; then
        warn "پوشهٔ بکاپ نمونه symlink است؛ scrub روی هدف آن انجام نشد. آن را دستی بررسی کنید: ${INST_DIR_REAL}/backups"
        return 0
    fi
    backups_dir_safe || return 0
    recover_reinstall_asides
    for d in "${INST_DIR}/backups"/* "${INST_DIR}/backups"/.snapshot.* \
             "${INST_DIR}/backups"/.reinstall-data*; do
        [ -e "${d}" ] || [ -L "${d}" ] || continue
        # Never recurse/truncate through a planted symlink.
        if [ -L "${d}" ]; then rm -f "${d}"; continue; fi
        [ -d "${d}" ] || continue
        # Stale snapshot temp dirs (killed mid-backup) hold join
        # codes/keys and are never restorable: remove them. The
        # reinstall data snapshot of the operation running right
        # now is the one exception: it is that operation's
        # rollback source and is removed by the operation itself
        # on success or after a successful rollback restore.
        [ -n "${except_dir}" ] && [ "${d}" = "${except_dir}" ] && continue
        # Match on the basename only: a parent path segment such
        # as ".tmp-test" must never classify a real backup as a
        # stale temp dir.
        case "${d##*/}" in
            .reinstall-data.tmp.*)
                # Incomplete snapshot (killed mid-copy): never
                # restorable, holds credential copies: remove.
                rm -rf "${d}"; continue ;;
            .reinstall-data*)
                [ -n "${REINSTALL_DATA_SNAPSHOT_DIR:-}" ] \
                    && [ "${d}" = "${REINSTALL_DATA_SNAPSHOT_DIR}" ] \
                    && continue
                if [ -f "${d}/COMPLETE" ] && [ -f "${d}/entries.tsv" ]; then
                    preserve_reinstall_snapshot "${d}"
                else
                    rm -rf "${d}"
                fi
                continue ;;
            *.tmp-*|.snapshot.*) rm -rf "${d}"; continue ;;
        esac
        # The node key pair snapshot is only for the running
        # operation's rollback; it must not accumulate in backups.
        rm -f "${d}/node-key.prev" "${d}/node-crt.prev"
        if [ -f "${d}/panel-join-code" ] && [ ! -L "${d}/panel-join-code" ]; then
            : > "${d}/panel-join-code" 2>/dev/null || rm -f "${d}/panel-join-code"
            chmod 0600 "${d}/panel-join-code" 2>/dev/null || true
        fi
        # فایل موقت بیرون پوشهٔ بکاپ است تا mtime پوشه عوض نشود و
        # هرس بر اساس تازگی، بکاپ جاری را اشتباهی حذف نکند.
        tmp="$(mktemp "${INST_DIR}/backups/.scrub.XXXXXX" 2>/dev/null || true)"
        [ -n "${tmp}" ] || continue
        if [ -f "${d}/node.env" ] && [ ! -L "${d}/node.env" ]; then
            grep -Ev '^(WPDNS_NODE_JOIN_CODE|RMD_NODE_JOIN_CODE|RMD_NODE_JOIN_TOKEN|[A-Z_]*ACTIVATION_KEY)=' \
                "${d}/node.env" > "${tmp}" || true
            cat "${tmp}" > "${d}/node.env" 2>/dev/null || true
            chmod 0600 "${d}/node.env" 2>/dev/null || true
        fi
        for f in "${d}/node.json" "${d}/config.json"; do
            [ -f "${f}" ] && [ ! -L "${f}" ] || continue
            if sed -E 's/("(WPDNS_NODE_JOIN_CODE|RMD_NODE_JOIN_CODE|RMD_NODE_JOIN_TOKEN|join_code)"[[:space:]]*:[[:space:]]*")[^"]*"/\1"/g' \
                "${f}" > "${tmp}" 2>/dev/null; then
                cat "${tmp}" > "${f}" 2>/dev/null || true
            fi
            chmod 0600 "${f}" 2>/dev/null || true
        done
        rm -f "${tmp}"
    done
    return 0
}

# هرس بکاپ‌های یک نوع: فقط ۳ تای آخر همین نمونه می‌ماند تا
# pre-connection/pre-uninstall (و pre-update) دیسک را پر نکنند.
prune_backups() { # prune_backups <pre-connection|pre-uninstall|pre-update> [except-backup-dir]
    case "$1" in
        pre-connection|pre-uninstall|pre-update) : ;;
        *) return 0 ;;
    esac
    if [ -L "${INST_DIR}/backups" ]; then
        warn "پوشهٔ بکاپ نمونه symlink است؛ هرس روی هدف آن انجام نشد. آن را دستی بررسی کنید: ${INST_DIR_REAL}/backups"
        return 0
    fi
    backups_dir_safe || return 0
    # بکاپ جاری عملیات (آرگومان دوم) هرگز هرس نمی‌شود؛ با آن ۲ تای دیگر
    # و بدون آن ۳ تای آخر می‌ماند.
    local except_dir="${2:-}" keep_from=4
    [ -n "${except_dir}" ] && keep_from=3
    # shellcheck disable=SC2012
    ls -1dt "${INST_DIR}/backups/$1"-* 2>/dev/null \
        | { if [ -n "${except_dir}" ]; then
                grep -vxF "${except_dir}" || true
            else
                cat
            fi; } \
        | tail -n "+${keep_from}" \
        | while IFS= read -r old_backup; do
            case "${old_backup}" in
                "${INST_DIR}/backups/$1-"*)
                    # Never recurse through a symlink planted in backups/.
                    if [ -L "${old_backup}" ]; then
                        rm -f "${old_backup}"
                    elif [ -d "${old_backup}" ]; then
                        rm -rf "${old_backup}"
                    fi
                    ;;
            esac
        done || true
    return 0
}

# ------------------------------------------------------------------------------
# اسنپ‌شات دادهٔ reinstall: بکاپ معمول قبل از آپدیت عمداً credential/داده
# را کپی نمی‌کند (داده دست نمی‌خورد و کپی credential نباید در بکاپ‌ها
# انباشته شود)، ولی در نصب مجدد اگر باینری تازه داده را تغییر داد و بعد
# سلامت هویتی رد شد، برگشت باید داده را هم به قبل برگرداند. پس فقط برای
# مدت همین عملیات، بعد از توقف اثبات‌شدهٔ سرویس، از پوشه‌های دادهٔ همین
# نمونه اسنپ‌شات اعتبارسنجی‌شده گرفته می‌شود؛ بعد از موفقیت یا برگشت
# موفق پاک می‌شود و فقط اگر برگشت داده خودش شکست خورد، با نام recovery
# می‌ماند و مسیرش گفته می‌شود. اسنپ‌شات ناقص (قطع وسط کپی) هرگز
# برگردانده نمی‌شود: نشان COMPLETE آخر نوشته و پوشه اتمیک rename می‌شود.
# ------------------------------------------------------------------------------
# پوشه‌های دادهٔ همین نمونه که هویت/مصرف/کاربران در آن‌هاست: دادهٔ سطح
# نمونه، data_dir کانفیگ و data_dir هر اتصال؛ تودرتوها یک بار می‌آیند و
# مسیر بیرون نمونه هرگز وارد اسنپ‌شات/برگشت نمی‌شود.
reinstall_data_dirs() {
    local -a dirs=("${INST_DIR}/data" "$(instance_data_fs_dir)")
    local -A seen=()
    local i d other skip
    for i in "${!PANEL_NAMES[@]}"; do
        dirs+=("$(panel_data_fs_dir "${PANEL_NAMES[$i]}")")
    done
    for d in "${dirs[@]}"; do
        case "${d}" in
            "${INST_DIR}/"*) : ;;
            *) continue ;;
        esac
        [ -n "${seen[${d}]:-}" ] && continue
        seen["${d}"]=1
        skip=0
        for other in "${dirs[@]}"; do
            [ "${other}" = "${d}" ] && continue
            case "${d}" in
                "${other}/"*) skip=1; break ;;
            esac
        done
        [ "${skip}" = "1" ] && continue
        printf '%s\n' "${d}"
    done
}

# هش محتوای یک پوشهٔ داده برای اعتبارسنجی کپی اسنپ‌شات/برگشت: فایل‌های
# معمولی با sha256 و symlinkها با مقصدشان؛ خود credential خوانده و چاپ
# نمی‌شود، فقط هشش برای مقایسهٔ برابری استفاده می‌شود.
reinstall_dir_manifest() { # reinstall_dir_manifest <dir>
    ( cd "$1" 2>/dev/null && {
        find . -type f -exec sha256sum {} + 2>/dev/null | sort
        find . -type l -printf 'link %p -> %l\n' 2>/dev/null | sort
      } )
}

reinstall_snapshot_data() {
    REINSTALL_DATA_SNAPSHOT_DIR=""
    ensure_backups_dir
    local tmp final idx=0 dir rel mode
    tmp="$(mktemp -d "${INST_DIR}/backups/.reinstall-data.tmp.XXXXXX")" \
        || return 1
    chmod 0700 "${tmp}"
    : > "${tmp}/entries.tsv"
    chmod 0600 "${tmp}/entries.tsv"
    while IFS= read -r dir; do
        [ -n "${dir}" ] || continue
        idx=$((idx + 1))
        rel="${dir#"${INST_DIR}"/}"
        if [ -d "${dir}" ] && [ ! -L "${dir}" ]; then
            mode="$(stat -c '%a' "${dir}" 2>/dev/null || printf '700')"
            mkdir -p "${tmp}/${idx}" || { rm -rf "${tmp}"; return 1; }
            chmod 0700 "${tmp}/${idx}"
            cp -a "${dir}/." "${tmp}/${idx}/" \
                || { rm -rf "${tmp}"; return 1; }
            reinstall_dir_manifest "${dir}" > "${tmp}/${idx}.sha256" \
                || { rm -rf "${tmp}"; return 1; }
            chmod 0600 "${tmp}/${idx}.sha256"
            reinstall_dir_manifest "${tmp}/${idx}" \
                | cmp -s - "${tmp}/${idx}.sha256" \
                || { rm -rf "${tmp}"; return 1; }
            printf '%s\t%s\tpresent\t%s\n' "${idx}" "${rel}" "${mode}" \
                >> "${tmp}/entries.tsv" || { rm -rf "${tmp}"; return 1; }
        elif [ -e "${dir}" ] || [ -L "${dir}" ]; then
            # مسیر داده فایل یا symlink است: هویت روی مسیر سالم نیست و
            # اسنپ‌شات/برگشت روی آن امن نیست؛ عملیات قبل از تغییر می‌ایستد.
            rm -rf "${tmp}"
            return 1
        else
            printf '%s\t%s\tabsent\t700\n' "${idx}" "${rel}" \
                >> "${tmp}/entries.tsv" || { rm -rf "${tmp}"; return 1; }
        fi
    done <<EOF_REINSTALL_DIRS
$(reinstall_data_dirs)
EOF_REINSTALL_DIRS
    # Round 18: every copied data file durable before COMPLETE
    # marks the snapshot usable for a rollback after a power cut.
    fsync_tree "${tmp}" || { rm -rf "${tmp}"; return 1; }
    printf 'complete\n' > "${tmp}/COMPLETE" || { rm -rf "${tmp}"; return 1; }
    chmod 0600 "${tmp}/COMPLETE"
    fsync_path "${tmp}/COMPLETE"
    fsync_path "${tmp}"
    final="${INST_DIR}/backups/.reinstall-data-$$"
    if [ -L "${final}" ]; then rm -f "${final}"; else rm -rf "${final}"; fi
    mv -f "${tmp}" "${final}" || { rm -rf "${tmp}"; return 1; }
    fsync_path "${INST_DIR}/backups"
    REINSTALL_DATA_SNAPSHOT_DIR="${final}"
    return 0
}

# برگرداندن داده از اسنپ‌شات reinstall (فقط اسنپ‌شات کامل). هر پوشه با
# کنارگذاشتن نسخهٔ فعلی و کپی اعتبارسنجی‌شده جایگزین می‌شود؛ اگر کپی
# شکست خورد نسخهٔ کنارگذاشته‌شده برمی‌گردد. موفقیت یعنی اسنپ‌شات پاک
# می‌شود تا کپی credential نماند؛ شکست یعنی اسنپ‌شات با نام recovery
# می‌ماند و مسیرش در هشدار می‌آید.
reinstall_restore_data() {
    local snap="${REINSTALL_DATA_SNAPSHOT_DIR:-}"
    [ -n "${snap}" ] || return 0
    if [ ! -f "${snap}/COMPLETE" ] || [ ! -f "${snap}/entries.tsv" ]; then
        warn "اسنپ‌شات دادهٔ نصب مجدد کامل نیست و داده از روی آن برگردانده نشد؛ دادهٔ فعلی دست‌نخورده ماند."
        rm -rf "${snap}"
        REINSTALL_DATA_SNAPSHOT_DIR=""
        return 1
    fi
    local idx rel state mode target aside ok=1
    while IFS="$(printf '\t')" read -r idx rel state mode; do
        [ -n "${idx}" ] || continue
        case "${rel}" in
            ""|/*|../*|*/../*|*/..) ok=0; break ;;
        esac
        target="${INST_DIR}/${rel}"
        case "${target}" in
            "${INST_DIR}/"*) : ;;
            *) ok=0; break ;;
        esac
        if [ "${state}" = "absent" ]; then
            if [ -L "${target}" ]; then rm -f "${target}"; else rm -rf "${target}"; fi
            continue
        fi
        [ -d "${snap}/${idx}" ] || { ok=0; break; }
        aside="${target}.reinstall-rollback-$$"
        if [ -L "${aside}" ]; then rm -f "${aside}"; else rm -rf "${aside}"; fi
        if [ -e "${target}" ] || [ -L "${target}" ]; then
            mv -f "${target}" "${aside}" || { ok=0; break; }
        fi
        mkdir -p "$(dirname "${target}")" || { ok=0; break; }
        if cp -a "${snap}/${idx}" "${target}" \
            && reinstall_dir_manifest "${target}" \
                | cmp -s - "${snap}/${idx}.sha256"; then
            case "${mode}" in ''|*[!0-7]*) mode=700 ;; esac
            chmod "${mode}" "${target}" 2>/dev/null || true
            chown "${INST_USER}:${INST_USER}" "${target}" 2>/dev/null || true
            if [ -L "${aside}" ]; then rm -f "${aside}"; else rm -rf "${aside}"; fi
        else
            if [ -L "${target}" ]; then rm -f "${target}"; else rm -rf "${target}"; fi
            if [ -e "${aside}" ] || [ -L "${aside}" ]; then
                mv -f "${aside}" "${target}" || true
            fi
            ok=0; break
        fi
    done < "${snap}/entries.tsv"
    if [ "${ok}" = "1" ]; then
        rm -rf "${snap}"
        REINSTALL_DATA_SNAPSHOT_DIR=""
        return 0
    fi
    local recovery="${INST_DIR}/backups/pre-reinstall-recovery-$(date +%Y%m%d-%H%M%S)-$$"
    if mv -f "${snap}" "${recovery}" 2>/dev/null; then
        warn "برگشت دادهٔ نصب مجدد کامل نشد؛ اسنپ‌شات داده برای بازیابی دستی نگه داشته شد: ${INST_DIR_REAL}/backups/$(basename "${recovery}") — آن را جایی ارسال نکنید و قبل از حذف دستی، وضعیت نود را با پشتیبانی بررسی کنید."
    else
        warn "برگشت دادهٔ نصب مجدد کامل نشد و اسنپ‌شات داده سر جایش ماند: ${INST_DIR_REAL}/backups/$(basename "${snap}") — آن را جایی ارسال نکنید."
    fi
    REINSTALL_DATA_SNAPSHOT_DIR=""
    return 1
}

# بعد از موفقیت نصب مجدد، اسنپ‌شات داده دیگر لازم نیست و پاک می‌شود تا
# کپی credential/داده در بکاپ‌ها نماند؛ دادهٔ اصلی سر جایش است.
reinstall_discard_data_snapshot() {
    local snap="${REINSTALL_DATA_SNAPSHOT_DIR:-}"
    [ -n "${snap}" ] || return 0
    case "${snap}" in
        "${INST_DIR}/backups/.reinstall-data-"*)
            if [ -L "${snap}" ]; then rm -f "${snap}"; else rm -rf "${snap}"; fi
            ;;
    esac
    REINSTALL_DATA_SNAPSHOT_DIR=""
}

reinstall_snapshot_kept_warn() {
    [ -n "${REINSTALL_DATA_SNAPSHOT_DIR:-}" ] || return 0
    warn "اسنپ‌شات دادهٔ نصب مجدد برای بررسی دستی نگه داشته شد: ${INST_DIR_REAL}/backups/$(basename "${REINSTALL_DATA_SNAPSHOT_DIR}") — آن را جایی ارسال نکنید."
}

# بعد از شروع سرویس، مدت کوتاهی منتظر credential همان اتصال می‌مانیم تا
# کد مصرف‌شده از join-code خودش پاک شود. نبودنش یعنی اتصال هنوز کامل
# نشده؛ کد برای تلاش دوبارهٔ همان اتصال می‌ماند و خروجی همچنان pending
# approval است. اتصال‌های دیگر در این انتظار دست نمی‌خورند.
wait_for_join() { # wait_for_join [node-name]
    local waited=0 target="${1:-${TARGET_PANEL_NAME}}"
    while :; do
        if [ -n "${target}" ] && panel_joined "${target}"; then
            scrub_panel_join_code "${target}"
            scrub_join_code_env
            JOIN_STATE="$(derive_join_state)"
            return 0
        fi
        if [ -z "${target}" ] && node_joined; then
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

# Identity health (round 9): "unit active" alone proved
# nothing — an old process that never restarted, a foreign
# binary in the unit, or a stale status file all read active.
# The running process must be this instance's binary
# (MainPID exe), and its status.json must be fresh for this
# activation (started_at >= unit ActiveEnterTimestamp), name
# this instance, bind the configured IP and report the
# installed binary's version.
HEALTH_STATUS_FILE=""
HEALTH_EXPECTED_NAME=""
node_identity_ok() {
    # Fallbacks for paths that did not just write the config
    # (restart): expected name/data_dir come from node.json.
    if { [ -z "${HEALTH_EXPECTED_NAME:-}" ] \
        || [ -z "${HEALTH_STATUS_FILE:-}" ]; } \
        && [ -f "${INST_CONFIG:-}" ]; then
        # Top-level values only (preserved_config_values skips
        # panels[]): the first data_dir in the file is a
        # panel's, not the instance's status directory.
        local _preserved _cfg_data
        _preserved="$(preserved_config_values "${INST_CONFIG}")"
        if [ -z "${HEALTH_EXPECTED_NAME:-}" ]; then
            HEALTH_EXPECTED_NAME="$(printf '%s\n' "${_preserved}" \
                | sed -n 's/^name=//p' | head -n 1)"
        fi
        if [ -z "${HEALTH_STATUS_FILE:-}" ]; then
            _cfg_data="$(printf '%s\n' "${_preserved}" \
                | sed -n 's/^data_dir=//p' | head -n 1)"
            if [ -n "${_cfg_data}" ]; then
                HEALTH_STATUS_FILE="$(config_fs_path "${_cfg_data}")/status.json"
            fi
        fi
    fi
    local status_file="${HEALTH_STATUS_FILE:-${INST_DATA_DIR}/status.json}"
    [ -f "${status_file}" ] && [ ! -L "${status_file}" ] || return 1
    local st_name st_version st_started st_bind
    st_name="$(sed -n 's/.*"name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "${status_file}" | head -n 1)"
    st_version="$(sed -n 's/.*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "${status_file}" | head -n 1)"
    st_started="$(sed -n 's/.*"started_at"[[:space:]]*:[[:space:]]*\([0-9]*\).*/\1/p' "${status_file}" | head -n 1)"
    st_bind="$(sed -n 's/.*"bind_ip"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "${status_file}" | head -n 1)"
    [ -n "${st_name}" ] && [ -n "${st_version}" ] \
        && [ -n "${st_started}" ] || return 1
    [ "${st_name}" = "${HEALTH_EXPECTED_NAME:-${INST_NAME}}" ] || return 1
    if [ -n "${BIND_IP:-}" ] && [ -n "${st_bind}" ]; then
        [ "${st_bind}" = "${BIND_IP}" ] || return 1
    fi
    # Version must match the binary on disk (the one this
    # operation installed or rolled back to).
    if [ -x "${INST_DIR}/bin/rmd-node" ]; then
        local bin_version
        bin_version="$(run_instance_binary -version 2>/dev/null \
            | grep -oE 'v?[0-9]+\.[0-9]+\.[0-9]+' | head -n 1 || true)"
        if [ -n "${bin_version}" ]; then
            [ "${st_version#v}" = "${bin_version#v}" ] || return 1
        fi
    fi
    # Freshness vs this activation, when systemd reports it.
    local enter enter_epoch
    enter="$(systemctl show "${INST_UNIT}" \
        --property=ActiveEnterTimestamp --value 2>/dev/null || true)"
    if [ -n "${enter}" ]; then
        enter_epoch="$(date -d "${enter}" +%s 2>/dev/null || true)"
        case "${enter_epoch}" in
            ''|*[!0-9]*) : ;;
            *) [ "${st_started}" -ge $((enter_epoch - 2)) ] || return 1 ;;
        esac
    fi
    # The unit's main process must be this instance's binary.
    if [ "${FAKE_ROOT}" != "1" ]; then
        local main_pid exe
        main_pid="$(systemctl show "${INST_UNIT}" \
            --property=MainPID --value 2>/dev/null || true)"
        case "${main_pid}" in ''|*[!0-9]*|0) return 1 ;; esac
        exe="$(readlink "/proc/${main_pid}/exe" 2>/dev/null || true)"
        [ "${exe}" = "${INST_DIR_REAL}/bin/rmd-node" ] || return 1
    fi
    return 0
}

service_stays_up() {
    local stable=0 attempt=0 limit=$((HEALTH_STABLE + 40))
    [ "${HEALTH_STABLE}" -eq 0 ] && HEALTH_STABLE=1
    while [ "${attempt}" -lt "${limit}" ]; do
        attempt=$((attempt + 1))
        if systemctl is-active --quiet "${INST_UNIT}" 2>/dev/null \
            && node_identity_ok; then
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

# Stop a unit and prove it stopped. "systemctl stop || true" followed
# by deleting files left a still-running process holding 53/80/443
# with its binary/config gone when stop failed or timed out.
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

# ------------------------------------------------------------------------------
# نصب / آپدیت درجا. ترتیب امن: preflight، دانلود و بررسی، بعد تغییرات —
# و تغییرات فقط داخل پوشه و unit همین نمونه است.
# ------------------------------------------------------------------------------
# نشان معتبر keep-data همین نمونه؟ (uninstall --keep-data آن را گذاشته
# است؛ اسم داخلش باید همان اسم نمونه باشد وگرنه فایل خارجی حساب می‌شود.)
kept_data_marker_valid() {
    [ -f "${INST_KEEP_DATA_FILE}" ] \
        && [ "$(manifest_get "${INST_KEEP_DATA_FILE}" name)" = "${INST_NAME}" ]
}

check_foreign_collision() {
    EXISTING=0
    KEPT_DATA=0
    RECOVERED_MANIFEST=0
    if [ -f "${INST_MANIFEST}" ]; then
        local mname
        mname="$(manifest_get "${INST_MANIFEST}" name)"
        if [ "${mname}" = "${INST_NAME}" ]; then
            EXISTING=1
            return 0
        fi
        # Corrupt manifest, healthy node.json + credential:
        # recover this instance instead of dead-ending.
        if instance_recoverable "${INST_DIR}" "${INST_NAME}"; then
            EXISTING=1
            RECOVERED_MANIFEST=1
            warn "manifest نمونهٔ «${INST_NAME}» خراب است ولی node.json و credential سالم‌اند؛ نمونه از روی همان‌ها بازیابی و manifest از نو نوشته می‌شود."
            return 0
        fi
        die "manifest موجود در ${INST_DIR_REAL} متعلق به نمونهٔ دیگری است؛ چیزی دست نخورد."
    fi
    if kept_data_marker_valid; then
        # نصب دوبارهٔ همان نام بعد از uninstall --keep-data: پوشه، کانفیگ
        # و دادهٔ خود نمونه مانده و کاربر سیستمی هم اگر purge نشده باشد
        # مال خودش است؛ این فایل خارجی نیست و نصب از همان داده ادامه
        # می‌دهد. یونیت/etc در uninstall پاک شده‌اند و از نو ساخته می‌شوند.
        EXISTING=1
        KEPT_DATA=1
        return 0
    fi
    if instance_recoverable "${INST_DIR}" "${INST_NAME}"; then
        EXISTING=1
        RECOVERED_MANIFEST=1
        warn "manifest نمونهٔ «${INST_NAME}» پیدا نشد ولی node.json و credential سالم‌اند؛ نمونه از روی همان‌ها بازیابی و manifest از نو نوشته می‌شود."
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
    warn "برگشت نصب تازه: فقط فایل‌ها و سرویس همین نمونه («${INST_NAME}») پاک می‌شود."
    stop_verified "${INST_UPDATE_PATH_UNIT}" || true
    stop_verified "${INST_UPDATE_UNIT}" || true
    systemctl disable "${INST_UPDATE_PATH_UNIT}" \
        "${INST_UPDATE_UNIT}" >/dev/null 2>&1 || true
    stop_verified "${INST_UNIT}" || true
    systemctl disable "${INST_UNIT}" >/dev/null 2>&1 || true
    rm -f "${INST_UNIT_FILE}" "${INST_UPDATE_UNIT_FILE}" "${INST_UPDATE_PATH_FILE}"
    systemctl daemon-reload >/dev/null 2>&1 || true
    rm -rf "${INST_DIR}" "${INST_ETC}"
    if [ "${CREATED_USER}" = "1" ]; then
        userdel "${INST_USER}" >/dev/null 2>&1 || true
    fi
}

# برگرداندن یک فایل از بکاپ عملیات: اگر قبل از عملیات بود نسخهٔ قبلی
# برمی‌گردد و اگر نبود (نشان .absent در بکاپ) فایل تازهٔ همین تلاش پاک
# می‌شود. نبود هر دو نشان یعنی آن عملیات اصلاً این فایل را دست نزده
# (مثل add/delete اتصال) و اینجا هم دست نمی‌خورد.
restore_backup_file() { # restore_backup_file <backup_dir> <name> <dest> <mode>
    local backup_dir="$1" name="$2" dest="$3" mode="$4"
    [ -n "${backup_dir}" ] || return 0
    if [ -f "${backup_dir}/${name}.prev" ]; then
        mkdir -p "$(dirname "${dest}")"
        backup_copy_validated "${backup_dir}/${name}.prev" \
            "${dest}" "${mode}" || return 1
    elif [ -f "${backup_dir}/${name}.absent" ]; then
        rm -f "${dest}"
    fi
}

# عکسِ قبل از عملیات از یک فایل برای rollback: بودنش با .prev و نبودنش
# با .absent ثبت می‌شود تا rollback دقیقاً همان وضعیت را برگرداند.
snapshot_backup_file() { # snapshot_backup_file <backup_dir> <name> <src>
    local backup_dir="$1" name="$2" src="$3"
    if [ -f "${src}" ]; then
        backup_copy_validated "${src}" "${backup_dir}/${name}.prev" 0600 \
            || return 1
        rm -f "${backup_dir}/${name}.absent"
    else
        : > "${backup_dir}/${name}.absent"
        rm -f "${backup_dir}/${name}.prev"
    fi
}

restore_existing_backup() { # restore_existing_backup <backup_dir>
    local backup_dir="$1"
    # Only a COMPLETE backup may be restored. A partial snapshot
    # (full disk / interrupt mid-copy) must never overwrite the
    # healthy config; the caller restarts the untouched service.
    if [ -n "${backup_dir}" ] && [ ! -f "${backup_dir}/COMPLETE" ]; then
        warn "بکاپ rollback کامل نیست و چیزی از آن برگردانده نشد؛ کانفیگ سالم فعلی دست‌نخورده ماند."
        reinstall_snapshot_kept_warn
        return 1
    fi
    if [ -L "${INST_DIR}/backups" ] \
        || { [ -n "${backup_dir}" ] && [ -L "${backup_dir}" ]; }; then
        warn "پوشهٔ بکاپ نمونه symlink است و rollback از روی آن انجام نشد؛ کانفیگ فعلی دست‌نخورده ماند."
        reinstall_snapshot_kept_warn
        return 1
    fi
    # Prove the old process stopped before restoring config/
    # join code/binary under it (round 9).
    if ! stop_verified "${INST_UNIT}"; then
        warn "سرویس نمونه متوقف نشد و rollback انجام نشد؛ کانفیگ فعلی دست‌نخورده ماند."
        reinstall_snapshot_kept_warn
        return 1
    fi
    # یونیت‌هایی که قبل از این تلاش نبودند و تازه ساخته/فعال شده‌اند
    # اول خاموش و غیرفعال می‌شوند تا بعد از پاک‌شدن فایلشان سرویس یا
    # watcher شبحی نماند (نصب دوباره بعد از uninstall --keep-data و
    # آپدیت نمونهٔ قدیمی بدون یونیت update/helper).
    if [ -n "${backup_dir}" ] && [ -f "${backup_dir}/unit.absent" ]; then
        systemctl disable "${INST_UNIT}" >/dev/null 2>&1 || true
    fi
    if [ -n "${backup_dir}" ] && [ -f "${backup_dir}/update-path.absent" ]; then
        systemctl stop "${INST_UPDATE_PATH_UNIT}" >/dev/null 2>&1 || true
        systemctl disable "${INST_UPDATE_PATH_UNIT}" >/dev/null 2>&1 || true
    fi
    if [ -n "${backup_dir}" ] && [ -f "${backup_dir}/update-unit.absent" ]; then
        systemctl stop "${INST_UPDATE_UNIT}" >/dev/null 2>&1 || true
        systemctl disable "${INST_UPDATE_UNIT}" >/dev/null 2>&1 || true
    fi
    # Round 19: track whether the binary actually rolled back,
    # so the binary.sha256 pin below follows the binary that is
    # really on disk (see the pin restore after the units).
    local _bin_restored=0 _bin_want=""
    if [ -n "${backup_dir}" ] && [ -f "${backup_dir}/bin.snapshot" ] \
        && [ -f "${INST_DIR}/bin/rmd-node.prev" ]; then
        # Verify the rollback binary against the checksum taken
        # at snapshot time before it replaces the running one.
        local _bin_got
        _bin_want="$(cat "${backup_dir}/bin.sha256" 2>/dev/null || true)"
        _bin_got="$(sha256sum "${INST_DIR}/bin/rmd-node.prev" \
            2>/dev/null | awk '{print $1}')"
        if [ "${#_bin_want}" -eq 64 ] && [ "${_bin_got}" != "${_bin_want}" ]; then
            warn "باینری rollback با checksum زمان بکاپ نمی‌خواند و برگردانده نشد؛ باینری فعلی ماند."
        else
            # Validated COPY (round 8): mv consumed .prev, so a
            # second rollback had no binary left. backup_copy_
            # validated byte-compares and renames atomically;
            # .prev itself stays for the next rollback.
            if backup_copy_validated "${INST_DIR}/bin/rmd-node.prev" \
                "${INST_DIR}/bin/rmd-node" 0755; then
                _bin_got="$(sha256sum "${INST_DIR}/bin/rmd-node" \
                    2>/dev/null | awk '{print $1}')"
                if [ "${#_bin_want}" -eq 64 ] && [ "${_bin_got}" != "${_bin_want}" ]; then
                    warn "باینری برگشته با checksum زمان بکاپ نمی‌خواند؛ وضعیت نود را بررسی کنید."
                else
                    _bin_restored=1
                    [ "${#_bin_want}" -eq 64 ] || _bin_want="${_bin_got}"
                fi
            else
                warn "کپی باینری rollback کامل نشد؛ باینری فعلی ماند و .prev حفظ شد."
            fi
        fi
    elif [ -n "${backup_dir}" ] && [ -f "${backup_dir}/bin.absent" ]; then
        rm -f "${INST_DIR}/bin/rmd-node" "${INST_DIR}/bin/rmd-node.new"
        _bin_restored=1
    fi
    restore_backup_file "${backup_dir}" unit "${INST_UNIT_FILE}" 0644
    restore_backup_file "${backup_dir}" update-unit \
        "${INST_UPDATE_UNIT_FILE}" 0644
    restore_backup_file "${backup_dir}" update-path \
        "${INST_UPDATE_PATH_FILE}" 0644
    restore_backup_file "${backup_dir}" update-helper \
        "${INST_UPDATE_HELPER}" 0755
    # Round 19: the checksum pin rolls back with the binary.
    # write_update_units pinned the NEW binary; without this the
    # root helper refused the restored old binary against the
    # new pin and staged updates/reinstalls dead-ended. Only a
    # proven binary rollback moves the pin: when the binary
    # restore failed, the current binary stays and its (new)
    # pin is the one that matches it. Backups taken before the
    # pin was snapshotted carry no pin record — re-pin to the
    # verified restored binary instead. Operations that never
    # touched the binary (add/delete connection) have neither
    # record and leave the pin exactly as it is.
    if [ "${_bin_restored}" = "1" ] && [ -n "${backup_dir}" ]; then
        if [ -f "${backup_dir}/binary-sha256.prev" ] \
            || [ -f "${backup_dir}/binary-sha256.absent" ]; then
            restore_backup_file "${backup_dir}" binary-sha256 \
                "${INST_ETC}/binary.sha256" 0600 \
                || warn "رکورد checksum باینری (binary.sha256) برنگشت؛ آپدیت خودکار از پنل ممکن است باینری برگشته را قبول نکند. نصب‌کننده نود را یک بار با update اجرا کنید تا رکورد دوباره ثبت شود."
        elif [ -f "${backup_dir}/bin.snapshot" ] \
            && [ "${#_bin_want}" -eq 64 ]; then
            local _pin_tmp=""
            mkdir -p "${INST_ETC}"
            _pin_tmp="$(mktemp "${INST_ETC}/.binary-sha.XXXXXX" 2>/dev/null || true)"
            if [ -n "${_pin_tmp}" ] \
                && printf '%s\n' "${_bin_want}" > "${_pin_tmp}"; then
                chmod 0600 "${_pin_tmp}"
                chown root:root "${_pin_tmp}" 2>/dev/null || true
                fsync_path "${_pin_tmp}"
                mv -f "${_pin_tmp}" "${INST_ETC}/binary.sha256"
                fsync_path "${INST_ETC}"
            else
                [ -n "${_pin_tmp}" ] && rm -f "${_pin_tmp}"
                warn "رکورد checksum باینری (binary.sha256) برای باینری برگشته ثبت نشد؛ آپدیت خودکار از پنل ممکن است آن را قبول نکند. نصب‌کننده نود را یک بار با update اجرا کنید تا رکورد دوباره ثبت شود."
            fi
        fi
    fi
    if [ -n "${backup_dir}" ] && [ -f "${backup_dir}/manifest.prev" ]; then
        backup_copy_validated "${backup_dir}/manifest.prev" \
            "${INST_MANIFEST}" 0600 || return 1
    elif [ -n "${backup_dir}" ] && [ -f "${backup_dir}/manifest.absent" ]; then
        # قبل از این تلاش manifest نبود (keep-data): manifest تازه پاک
        # و نشان keep-data برگردانده می‌شود تا نمونه شبح نشود و نصب
        # دوباره با همان نام از دادهٔ نگه‌داشته‌شده ادامه دهد.
        rm -f "${INST_MANIFEST}"
    fi
    if [ -n "${backup_dir}" ] && [ -f "${backup_dir}/keep-data.prev" ]; then
        backup_copy_validated "${backup_dir}/keep-data.prev" \
            "${INST_KEEP_DATA_FILE}" 0600 || return 1
    fi
    if [ -n "${backup_dir}" ] && [ -f "${backup_dir}/node.json" ]; then
        backup_copy_validated "${backup_dir}/node.json" \
            "${INST_CONFIG}" 0600 || return 1
        chown "${INST_USER}:${INST_USER}" "${INST_CONFIG}" 2>/dev/null || true
    elif [ -n "${backup_dir}" ] && [ -f "${backup_dir}/node.json.absent" ]; then
        rm -f "${INST_CONFIG}"
    fi
    if [ -n "${backup_dir}" ] && [ -f "${backup_dir}/node.env" ]; then
        mkdir -p "${INST_ETC}"
        backup_copy_validated "${backup_dir}/node.env" \
            "${INST_ENV_FILE}" 0600 || return 1
    elif [ -n "${backup_dir}" ] && [ -f "${backup_dir}/node.env.absent" ]; then
        rm -f "${INST_ENV_FILE}"
    fi
    # Node cert pair snapshot: a regenerated pair is rolled back
    # with everything else if the update fails health.
    restore_backup_file "${backup_dir}" node-crt "${INST_CERT_FILE}" 0644
    restore_backup_file "${backup_dir}" node-key "${INST_KEY_FILE}" 0600
    chown "${INST_USER}:${INST_USER}" "${INST_CERT_FILE}" \
        "${INST_KEY_FILE}" 2>/dev/null || true
    # پوشهٔ etc هم اگر قبل از این تلاش نبود تازه ساخته شده است و با
    # env/helper تازه‌اش پاک می‌شود؛ دادهٔ نمونه دست نمی‌خورد.
    if [ -n "${backup_dir}" ] && [ -f "${backup_dir}/etc.absent" ]; then
        rm -rf "${INST_ETC}"
    fi
    # کد اتصال هدف: اگر قبل از آپدیت فایلش بود برگردد، وگرنه فایل تازهٔ
    # این تلاش پاک شود تا کد مصرف‌نشده/اشتباه برای اتصال دیگری نماند.
    if [ -n "${backup_dir}" ] && [ -n "${TARGET_PANEL_NAME}" ]; then
        load_panels
        local join_file
        join_file="$(panel_join_fs_file "${TARGET_PANEL_NAME}")"
        if [ -f "${backup_dir}/panel-join-code" ]; then
            mkdir -p "$(dirname "${join_file}")"
            backup_copy_validated "${backup_dir}/panel-join-code" \
                "${join_file}" 0600 || return 1
            chown "${INST_USER}:${INST_USER}" "${join_file}" 2>/dev/null || true
        elif [ -f "${backup_dir}/panel-join-code.absent" ]; then
            rm -f "${join_file}"
        fi
    fi
    # reinstall: داده هم از اسنپ‌شات همان عملیات برمی‌گردد تا باینری
    # تازه‌ای که قبل از ردشدن سلامت، داده/credential را تغییر داده
    # باشد چیزی از خودش جا نگذارد. در عملیات‌های دیگر اسنپ‌شاتی نیست
    # و این قدم no-op است. استثنا: چرخش توکن شروع/نهایی شده باشد —
    # فایل credential فعلی همان توکن معتبر پنل است (جدید نهایی، یا
    # قبلیِ هنوز معتبر که توکن در انتظار را تحویل می‌گیرد) و
    # برگرداندن اسنپ‌شات می‌تواند توکن باطل‌شده را برگرداند و نود را
    # قفل کند؛ پس دادهٔ فعلی می‌ماند و فقط باینری/یونیت/کانفیگ برمی‌گردد.
    if [ "${REINSTALL_KEEP_DATA_ON_ROLLBACK:-0}" = "1" ]; then
        warn "داده و توکن فعلی نود نگه داشته شد (چرخش توکن شروع شده بود و برگرداندن توکن قبلی نود را قفل می‌کرد)؛ اسنپ‌شات داده دور انداخته شد."
        reinstall_discard_data_snapshot
    else
        reinstall_restore_data || true
    fi
    systemctl daemon-reload >/dev/null 2>&1 || true
}

# Rollback bodies for the transaction trap (see arm_txn). They read
# TXN_* globals set by the arming operation; locals of that operation
# are not visible here.
txn_rollback_install() {
    if [ "${EXISTING:-0}" = "1" ]; then
        # Interrupt during credential rotation: the current
        # credential file is whichever token the panel accepts;
        # restoring the snapshot could resurrect a revoked one.
        [ "${REINSTALL_ROTATION_STARTED:-0}" = "1" ] \
            && REINSTALL_KEEP_DATA_ON_ROLLBACK=1
        restore_existing_backup "${TXN_BACKUP_DIR}"
        scrub_backups_join_codes
        if [ "${KEPT_DATA:-0}" != "1" ] && [ "${TXN_WAS_ACTIVE}" = "1" ]; then
            systemctl restart "${INST_UNIT}" >/dev/null 2>&1 || true
            service_stays_up || true
        fi
    else
        rollback_fresh
    fi
}

TXN_NODE_NAME=""; TXN_DATA_DIR=""; TXN_ENTRY_EXISTS=0
TXN_DATA_EXISTED=0; TXN_CRED_EXISTED=0; TXN_ENTRY_URL=""
# rollback_add_connection <backup> <was_active> <entry_exists>
# <node> <data_dir> <data_existed> <cred_existed> [entry_url]:
# roll an add/join-connection attempt back AND prove it
# (round 19). The old shape ignored every result and announced
# "gateway به کانفیگ قبلی برگشت" even when the restore, the
# restart or the config itself had not come back. Proof is:
# restore reported success, node.json and manifest byte-match
# the backup, the connection entry is back to its pre-attempt
# state (absent for a new node, same panel URL for an existing
# one), and the service is in its pre-attempt state (restarted
# and staying up, or proven stopped). Returns non-zero when any
# of that cannot be proven; callers must not claim success then.
rollback_add_connection() {
    local backup_dir="$1" was_active="$2" entry_exists="$3"
    local node_name="$4" data_dir="$5" data_existed="$6"
    local cred_existed="$7" entry_url="${8:-}"
    local proven=1
    restore_existing_backup "${backup_dir}" || proven=0
    scrub_backups_join_codes
    if [ "${entry_exists}" != "1" ] && [ "${data_existed}" != "1" ]; then
        rm -rf "${data_dir}"
    elif [ "${entry_exists}" != "1" ] && [ "${cred_existed}" != "1" ]; then
        rm -f "${data_dir}/node-credential.json" \
              "${data_dir}/credential.json" \
              "${data_dir}/status.json"
    fi
    # Config/manifest must be byte-identical to the backup, not
    # merely "restore ran".
    if [ -n "${backup_dir}" ] && [ -f "${backup_dir}/node.json" ]; then
        cmp -s "${backup_dir}/node.json" "${INST_CONFIG}" || proven=0
    fi
    if [ -n "${backup_dir}" ] && [ -f "${backup_dir}/manifest.prev" ]; then
        cmp -s "${backup_dir}/manifest.prev" "${INST_MANIFEST}" \
            || proven=0
    fi
    load_panels
    if [ "${entry_exists}" = "1" ]; then
        if ! panel_index "${node_name}" >/dev/null; then
            proven=0
        elif [ -n "${entry_url}" ] \
            && [ "$(panel_url_of "${node_name}")" != "${entry_url}" ]; then
            proven=0
        fi
    elif panel_index "${node_name}" >/dev/null; then
        proven=0
    fi
    if [ "${was_active}" = "1" ]; then
        enable_or_warn "${INST_UNIT}"
        if ! systemctl restart "${INST_UNIT}" \
            || ! service_stays_up; then
            proven=0
        fi
    else
        stop_verified "${INST_UNIT}" || proven=0
    fi
    [ "${proven}" = "1" ]
}
txn_rollback_connection() {
    if rollback_add_connection "${TXN_BACKUP_DIR}" \
        "${TXN_WAS_ACTIVE}" "${TXN_ENTRY_EXISTS}" \
        "${TXN_NODE_NAME}" "${TXN_DATA_DIR}" \
        "${TXN_DATA_EXISTED}" "${TXN_CRED_EXISTED}" \
        "${TXN_ENTRY_URL}"; then
        ok "برگشت به وضعیت قبل از افزودن اتصال تأیید شد؛ کانفیگ قبلی gateway و وضعیت سرویس قبلی برگشتند."
        return 0
    fi
    warn "برگشت افزودن اتصال تأیید نشد: کانفیگ یا وضعیت سرویس gateway به وضعیت قبل برنگشته است. بکاپ در ${INST_DIR_REAL}/backups/ هست؛ چیزی را دستی پاک نکنید و وضعیت را بررسی کنید: bash install-rmd-node.sh status --gateway ${INST_NAME} — لاگ: bash install-rmd-node.sh logs --gateway ${INST_NAME}"
    return 1
}

TXN_TRASH_DIR=""; TXN_SECRET_DIR=""
# Secret/identity files of one connection: credential alone is not
# the whole identity — node-key.pem signs heartbeats and
# applied-config.json can serve the deleted customer's snapshot.
CONNECTION_SECRET_FILES="node-credential.json credential.json status.json node-key.pem node-cert.pem node.csr.pem identity.json applied-config.json acme.crt acme.key acme-account.key"
txn_rollback_delete() {
    restore_existing_backup "${TXN_BACKUP_DIR}"
    scrub_backups_join_codes
    if [ -n "${TXN_TRASH_DIR}" ] && [ -d "${TXN_TRASH_DIR}" ] \
        && [ ! -e "${TXN_DATA_DIR}" ]; then
        mkdir -p "$(dirname "${TXN_DATA_DIR}")"
        mv -f "${TXN_TRASH_DIR}" "${TXN_DATA_DIR}"
    fi
    if [ -n "${TXN_SECRET_DIR}" ] && [ -d "${TXN_SECRET_DIR}" ]; then
        local sf
        for sf in ${CONNECTION_SECRET_FILES}; do
            if [ -f "${TXN_SECRET_DIR}/${sf}" ] && [ ! -e "${TXN_DATA_DIR}/${sf}" ]; then
                mkdir -p "${TXN_DATA_DIR}"
                mv -f "${TXN_SECRET_DIR}/${sf}" "${TXN_DATA_DIR}/${sf}"
            fi
        done
        if [ -f "${TXN_SECRET_DIR}/instance-credential.json" ] \
            && [ ! -e "${INST_CREDENTIAL_FILE}" ]; then
            mv -f "${TXN_SECRET_DIR}/instance-credential.json" \
                "${INST_CREDENTIAL_FILE}"
        fi
        rm -rf "${TXN_SECRET_DIR}"
    fi
    load_panels
    if [ "${TXN_WAS_ACTIVE}" = "1" ]; then
        systemctl restart "${INST_UNIT}" >/dev/null 2>&1 || true
        service_stays_up || true
    fi
}

# prompt_node_name: هنگام نصب، اگر اسم نود با --name داده نشده باشد از
# نصاب پرسیده می‌شود (از ترمینال، حتی وقتی اسکریپت با curl پایپ شده).
# خالی یعنی node1. در اجرای غیرتعاملی (بدون ترمینال) همان node1 می‌ماند
# تا نصب خودکار گیر نکند.
prompt_node_name() {
    [ -n "${NAME}" ] && return 0
    # --yes is the non-interactive/robot form (round 15): it
    # must never read /dev/tty. Without --name the documented
    # default node1 is used, exactly as in a non-tty run.
    if [ "${ASSUME_YES}" = "1" ]; then
        NAME="node1"
        info "اسم نود: «node1» (پیش‌فرض اجرای غیرتعاملی --yes؛ برای اسم دیگر --name بدهید)."
        return 0
    fi
    local answer="" interactive=0 use_tty=0 read_ok=1
    if (exec 3<>/dev/tty) 2>/dev/null; then
        interactive=1; use_tty=1
    elif [ -t 0 ]; then
        interactive=1
    fi
    if [ "${interactive}" != "1" ]; then
        NAME="node1"
        return 0
    fi
    while true; do
        answer=""; read_ok=1
        if [ "${use_tty}" = "1" ]; then
            printf 'اسم نود را وارد کنید [node1]: ' > /dev/tty
            IFS= read -r answer < /dev/tty || read_ok=0
        else
            printf 'اسم نود را وارد کنید [node1]: '
            IFS= read -r answer || read_ok=0
        fi
        # trim spaces
        answer="$(printf '%s' "${answer}" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
        if [ "${read_ok}" != "1" ] && [ -z "${answer}" ]; then
            die "ورودی اسم نود خوانده نشد و نصب متوقف شد؛ چیزی تغییر نکرد. دستور را در ترمینال دوباره اجرا کنید یا اسم را با --name بدهید."
        fi
        NAME="${answer:-node1}"
        if valid_name "${NAME}"; then
            break
        fi
        warn "نام نود معتبر نیست: «${NAME}» — فقط حروف کوچک انگلیسی، عدد و خط تیره، شروع با حرف، حداکثر ۲۰ نویسه و بدون فاصله (مثل host یا node1). دوباره وارد کنید."
    done
    info "اسم نود: «${NAME}» — حالا سرور و پورت‌ها بررسی می‌شود، بعد آدرس پنل و کد اتصال همین مشتری پرسیده می‌شود."
}

# افزودن/وصل‌کردن یک اتصال جدا روی نمونهٔ موجود (gateway یا نمونهٔ
# هم‌IP): اسم نود، آدرس پنل همان مشتری و کد همان مشتری گرفته می‌شود و
# ورودی تازه به panels[] اضافه می‌شود. پنل/کد/کلید اتصال‌های دیگر
# خوانده یا عوض نمی‌شود؛ فقط پروسهٔ درگاه مشترک restart می‌شود تا
# اتصال تازه بالا بیاید و اگر بالا نیامد کانفیگ قبلی برمی‌گردد.
migrate_legacy_env_code() {
    local legacy_code
    legacy_code="$(legacy_env_join_code)"
    [ -n "${legacy_code}" ] || return 0
    if panel_index "${INST_NAME}" >/dev/null \
        && ! panel_joined "${INST_NAME}" \
        && ! panel_join_code_stored "${INST_NAME}"; then
        write_panel_join_code "${INST_NAME}" "${legacy_code}"
    fi
    scrub_join_code_env
}

add_or_join_connection() { # add_or_join_connection <instance> <node-name>
    VALIDATE_CONFIG=1
    local gateway_name="$1" node_name="$2"
    valid_name "${gateway_name}" || die "نام gateway معتبر نیست."
    valid_name "${node_name}" || die "نام نود معتبر نیست."
    instance_paths "${gateway_name}"
    [ -f "${INST_MANIFEST}" ] && [ -f "${INST_CONFIG}" ] \
        || die "gateway با نام «${gateway_name}» پیدا نشد؛ اول نود اول را روی این سرور نصب کنید: sudo bash install-rmd-node.sh install --mode gateway"
    [ -x "${INST_DIR}/bin/rmd-node" ] && [ -f "${INST_UNIT_FILE}" ] \
        || die "باینری/سرویس gateway «${gateway_name}» کامل نیست؛ اول update همان نمونه را اجرا کنید. چیزی تغییر نکرد و کد مصرف نشد."
    local cfg_snapshot
    cfg_snapshot="$(config_snapshot_hash)"
    load_panels
    load_manifest_fields
    TARGET_PANEL_NAME="${node_name}"
    local entry_exists=0 existing_url=""
    if panel_index "${node_name}" >/dev/null; then
        entry_exists=1
        existing_url="$(panel_url_of "${node_name}")"
    fi

    if [ "${DRY_RUN}" = "1" ]; then
        if [ "${entry_exists}" = "1" ]; then
            ok "dry-run: اتصال «${node_name}» از قبل روی gateway «${gateway_name}» هست (پنل خودش: ${existing_url})."
        else
            ok "dry-run: نود تازهٔ «${node_name}» به‌عنوان اتصال جدا به gateway «${gateway_name}» روی ${BIND_IP} اضافه می‌شود."
            info "در نصب واقعی اسم نود، آدرس پنل همان مشتری و کد همان مشتری پرسیده می‌شود؛ درگاه فقط پورت‌های مشترک 53/80/443 را شریک می‌کند."
        fi
        info "هیچ فایل یا سرویسی تغییر نکرد و کد یک‌بارمصرف پرسیده/مصرف نشد."
        return 0
    fi

    if [ "${entry_exists}" = "1" ]; then
        if [ "${PANEL_URL_GIVEN}" = "1" ]; then
            read_panel_url 1
            if [ "${PANEL_URL}" != "${existing_url}" ]; then
                die "نود «${node_name}» از قبل به پنل خودش (${existing_url}) ثبت شده است و با این دستور به پنل دیگری منتقل نمی‌شود. چیزی تغییر نکرد و کد مصرف نشد؛ برای مشتری دیگر اسم نود تازه بدهید."
            fi
        fi
        PANEL_URL="${existing_url}"
        if panel_joined "${node_name}"; then
            if [ -n "${JOIN_CODE}" ] || [ -n "${JOIN_CODE_FILE}" ]; then
                warn "نود «${node_name}» قبلاً به پنل خودش وصل شده است؛ کد داده‌شده ذخیره یا مصرف نمی‌شود."
                JOIN_CODE=""; JOIN_CODE_FILE=""
            fi
            info "نود «${node_name}» روی gateway «${gateway_name}» | پنل خودش: ${existing_url} | درگاه فقط پورت‌های مشترک 53/80/443 است."
            print_join_state "$(panel_state "${node_name}")" "${node_name}"
            return 0
        fi
        # پنل این اتصال از قبل ثبت است؛ فقط کد خودش پرسیده می‌شود.
        JOIN_PANEL_KNOWN=1
        read_join_code 1
        JOIN_PANEL_KNOWN=0
    else
        # نود تازه: پنل و کد همان مشتری اجباری است و از مشتری قبلی
        # برداشته نمی‌شود.
        read_new_connection_inputs 1
        add_panel_entry "${node_name}" "${PANEL_URL}"
    fi

    acquire_installer_lock
    require_config_unchanged "${cfg_snapshot}"
    # بکاپ فقط کانفیگ/manifest/env همین نمونه و join-code همین اتصال.
    ensure_backups_dir
    local backup_dir="${INST_DIR}/backups/pre-connection-${node_name}-$(date +%Y%m%d-%H%M%S)-$$"
    backup_begin "${backup_dir}"
    local snap="${BACKUP_TMP_DIR}"
    backup_copy_validated "${INST_CONFIG}" "${snap}/node.json" 0600 \
        || { rm -rf "${snap}"; die "بکاپ قبل از اتصال کامل نشد؛ چیزی تغییر نکرد و کد مصرف نشد. فضای دیسک را بررسی کنید."; }
    backup_copy_validated "${INST_MANIFEST}" "${snap}/manifest.prev" 0600 \
        || { rm -rf "${snap}"; die "بکاپ قبل از اتصال کامل نشد؛ چیزی تغییر نکرد و کد مصرف نشد. فضای دیسک را بررسی کنید."; }
    if [ -f "${INST_ENV_FILE}" ]; then
        backup_copy_validated "${INST_ENV_FILE}" "${snap}/node.env" 0600 \
            || { rm -rf "${snap}"; die "بکاپ قبل از اتصال کامل نشد؛ چیزی تغییر نکرد و کد مصرف نشد. فضای دیسک را بررسی کنید."; }
    fi
    local join_file
    join_file="$(panel_join_fs_file "${node_name}")"
    if [ -f "${join_file}" ]; then
        backup_copy_validated "${join_file}" "${snap}/panel-join-code" 0600 \
            || { rm -rf "${snap}"; die "بکاپ قبل از اتصال کامل نشد؛ چیزی تغییر نکرد و کد مصرف نشد. فضای دیسک را بررسی کنید."; }
    else
        : > "${snap}/panel-join-code.absent"
    fi
    backup_finish "${backup_dir}" \
        || { rm -rf "${snap}"; die "بکاپ قبل از اتصال کامل نشد؛ چیزی تغییر نکرد و کد مصرف نشد. فضای دیسک را بررسی کنید."; }
    # کد بکاپ‌های قدیمی scrub و pre-connection/pre-uninstall هرس می‌شود؛
    # بکاپ جاری تا پایان عملیات برای rollback می‌ماند.
    scrub_backups_join_codes "${backup_dir}"
    prune_backups pre-connection "${backup_dir}"
    prune_backups pre-uninstall
    local was_active=0
    systemctl is-active --quiet "${INST_UNIT}" 2>/dev/null && was_active=1
    # دادهٔ نگه‌داشته‌شدهٔ همین نام (uninstall --keep-data قبلی) در
    # rollback این تلاش نباید پاک شود؛ فقط credential تازهٔ تلاش ناموفق
    # برداشته می‌شود تا نصب دوبارهٔ بعدی را دور نزند.
    local data_dir_pre data_existed=0 cred_existed=0
    data_dir_pre="$(panel_data_fs_dir "${node_name}")"
    [ -d "${data_dir_pre}" ] && data_existed=1
    if [ -f "${data_dir_pre}/node-credential.json" ] \
        || [ -f "${data_dir_pre}/credential.json" ]; then
        cred_existed=1
    fi

    TXN_BACKUP_DIR="${backup_dir}"; TXN_WAS_ACTIVE="${was_active}"
    TXN_NODE_NAME="${node_name}"; TXN_DATA_DIR="${data_dir_pre}"
    TXN_ENTRY_EXISTS="${entry_exists}"; TXN_DATA_EXISTED="${data_existed}"
    TXN_CRED_EXISTED="${cred_existed}"; TXN_ENTRY_URL="${existing_url}"
    arm_txn txn_rollback_connection
    # Prove the old gateway process stopped BEFORE the config
    # or join code changes (round 9): a still-running process
    # could spend the new code under the old config or rewrite
    # state over the new connection. On failure nothing has
    # changed yet and the old service keeps running.
    if [ "${was_active}" = "1" ] && ! stop_verified "${INST_UNIT}"; then
        disarm_txn
        die "سرویس gateway متوقف نشد؛ کانفیگ و کد اتصال تغییر نکرد و کد مصرف نشد. وضعیت را ببینید: bash install-rmd-node.sh status --gateway ${gateway_name}"
    fi
    ensure_panel_dirs
    migrate_legacy_env_code
    write_panel_join_code "${node_name}" "${JOIN_CODE}"
    JOIN_CODE=""
    if [ "${#PANEL_NAMES[@]}" -gt 1 ]; then MODE="gateway"; fi
    write_node_config "${INST_CONFIG}"
    JOIN_STATE="$(derive_join_state)"
    write_manifest
    ensure_env_file
    scrub_join_code_env

    enable_or_warn "${INST_UNIT}"
    if ! systemctl restart "${INST_UNIT}" || ! service_stays_up; then
        warn "اتصال تازه بالا نیامد؛ کانفیگ قبلی gateway برمی‌گردد تا نودهای دیگر آسیب نبینند…"
        # Round 19: success is claimed only when the rollback
        # is proven (config byte-match, entry state, service
        # state); otherwise say so plainly with the backup path.
        if rollback_add_connection "${backup_dir}" "${was_active}" \
            "${entry_exists}" "${node_name}" "${data_dir_pre}" \
            "${data_existed}" "${cred_existed}" "${existing_url}"; then
            disarm_txn
            die "افزودن نود «${node_name}» ناموفق بود و gateway به کانفیگ قبلی برگشت و فعال‌بودن قبلی‌اش تأیید شد؛ اتصال‌های دیگر حفظ شدند. لاگ: bash install-rmd-node.sh logs --gateway ${gateway_name} --name ${node_name}"
        fi
        disarm_txn
        die "افزودن نود «${node_name}» ناموفق بود و برگشت gateway به کانفیگ قبلی تأیید نشد؛ وضعیت فعلی را بررسی کنید و چیزی را دستی پاک نکنید. بکاپ در ${INST_DIR_REAL}/backups/ هست. وضعیت: bash install-rmd-node.sh status --gateway ${gateway_name} — لاگ: bash install-rmd-node.sh logs --gateway ${gateway_name} --name ${node_name}"
    fi
    wait_for_join "${node_name}"
    JOIN_STATE="$(derive_join_state)"
    write_manifest
    # موفقیت: کد اتصال از همهٔ بکاپ‌ها scrub و بکاپ‌ها هرس می‌شوند.
    scrub_backups_join_codes
    prune_backups pre-connection
    prune_backups pre-uninstall

    # رکورد قدیمیِ هم‌نام (بدون پنل/کد جدا) حالا اتصال واقعی شده است.
    if legacy_record_exists "${node_name}"; then
        rm -f "$(legacy_record_dir "${node_name}")/.rmd-node-logical" \
              "$(legacy_record_dir "${node_name}")/node.env"
        rmdir "$(legacy_record_dir "${node_name}")" 2>/dev/null || true
    fi

    disarm_txn
    echo
    if [ "${entry_exists}" = "1" ]; then
        ok "نود «${node_name}» با کد خودش به پنل خودش وصل شد."
    else
        ok "نود تازهٔ «${node_name}» به‌عنوان اتصال جدا به gateway «${gateway_name}» اضافه شد."
    fi
    info "  پنل این نود: ${PANEL_URL} | IP/پورت مشترک درگاه: ${BIND_IP} — DNS 53 (UDP/TCP)، HTTP 80، HTTPS/SNI 443"
    info "  هر مشتری پنل، کد و کلید/credential جدا دارد؛ درگاه فقط پورت‌های مشترک را شریک می‌کند و این نود به پنل مشتری دیگری نرفت."
    info "  دادهٔ این اتصال: $(panel_canonical_data_dir "${node_name}")"
    print_join_state "$(panel_state "${node_name}")" "${node_name}"
    info "  وضعیت این نود: bash install-rmd-node.sh status --gateway ${gateway_name} --name ${node_name}"
    info "  مصرف نودها: bash install-rmd-node.sh usage (لیست شماره‌دار می‌آید و شماره را انتخاب می‌کنید)"
}

# memory_max_kb: MEMORY_MAX in KiB, empty when unparseable.
memory_max_kb() {
    local num="${MEMORY_MAX%[KMG]}" unit="${MEMORY_MAX##*[0-9]}"
    case "${num}" in ''|*[!0-9]*) return 1 ;; esac
    [ "${#num}" -le 7 ] || return 1
    case "${unit}" in
        K) printf '%s' "$((10#${num}))" ;;
        M) printf '%s' "$((10#${num} * 1024))" ;;
        G) printf '%s' "$((10#${num} * 1048576))" ;;
        *) return 1 ;;
    esac
}
# validate_resource_limits [clamp_memory] [clamp_cpu] (round 18):
# a real floor, not just >0. MemoryMax=1K / CPUQuota=1% passed
# before and the node OOM/thrash-looped through health checks.
# The floor is the preflight minimum (256MB) and a quarter core.
# Values loaded from an existing manifest clamp UP to the floor
# with a warning (a panel reinstall must not die on a legacy
# tiny cap); values the operator just gave die with the floor
# named.
validate_resource_limits() {
    local clamp_mem="${1:-0}" clamp_cpu="${2:-0}"
    case "${MEMORY_MAX}" in
        *[!0-9KMG]*|"") die "سقف حافظه معتبر نیست؛ مثل 768M یا 1G بدهید." ;;
    esac
    case "${MEMORY_MAX}" in
        [0-9]*[KMG]) ;;
        *) die "سقف حافظه معتبر نیست؛ مثل 768M یا 1G بدهید." ;;
    esac
    local mem_kb=""
    mem_kb="$(memory_max_kb || true)"
    case "${mem_kb}" in
        ''|*[!0-9]*)
            die "سقف حافظه معتبر نیست؛ مثل 768M یا 1G بدهید." ;;
    esac
    if [ "${mem_kb}" -lt 262144 ]; then
        if [ "${clamp_mem}" = "1" ]; then
            warn "سقف حافظهٔ ثبت‌شدهٔ نمونه (${MEMORY_MAX}) کمتر از حداقل واقعی 256M بود و به 256M بالا برده شد؛ برای تغییرش install با --memory-max بزنید."
            MEMORY_MAX="256M"
        else
            die "سقف حافظه باید حداقل 256M باشد (پیش‌فرض 768M)؛ سقف کمتر نود را وسط کار OOM می‌کند. مثل --memory-max 768M بدهید؛ چیزی تغییر نکرد."
        fi
    fi
    case "${CPU_QUOTA}" in
        *[!0-9%]*|"") die "سقف CPU معتبر نیست؛ مثل 100% بدهید." ;;
    esac
    case "${CPU_QUOTA}" in
        [0-9]*%) ;;
        *) die "سقف CPU معتبر نیست؛ مثل 100% بدهید." ;;
    esac
    local cpu_num="${CPU_QUOTA%\%}"
    [ "${#cpu_num}" -le 5 ] \
        || die "سقف CPU معتبر نیست؛ مثل 100% بدهید."
    if [ "$((10#${cpu_num}))" -lt 25 ]; then
        if [ "${clamp_cpu}" = "1" ]; then
            warn "سقف CPU ثبت‌شدهٔ نمونه (${CPU_QUOTA}) کمتر از حداقل واقعی 25% بود و به 25% بالا برده شد؛ برای تغییرش install با --cpu-quota بزنید."
            CPU_QUOTA="25%"
        else
            die "سقف CPU باید حداقل 25% باشد (پیش‌فرض 100%)؛ سقف کمتر نود را گرسنه نگه می‌دارد. مثل --cpu-quota 100% بدهید؛ چیزی تغییر نکرد."
        fi
    fi
}

cmd_install() {
    VALIDATE_CONFIG=1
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
    validate_resource_limits

    # نصب نود تازه روی سروری که از قبل gateway/نمونه روی همان IP دارد:
    # اتصال جدا به همان درگاه مشترک اضافه می‌شود و اسم، آدرس پنل و کد
    # همان مشتری پرسیده می‌شود. standalone صریح روی همان IP تعارض است.
    if [ -n "${GATEWAY}" ]; then
        if [ "${MODE_GIVEN}" = "1" ] && [ "${MODE}" = "standalone" ]; then
            die "--gateway با --mode standalone نمی‌شود؛ نود تازه روی gateway اتصال جدا با پنل و کد خودش است. چیزی تغییر نکرد و کد مصرف نشد."
        fi
        add_or_join_connection "${GATEWAY}" "${NAME}"
        return 0
    fi
    instance_paths "${NAME}"
    # نصب دوبارهٔ همان نام بعد از uninstall --keep-data: دادهٔ خود نمونه
    # مانده است و نصب از همان‌جا ادامه می‌دهد؛ به gateway دیگری اضافه
    # نمی‌شود و دادهٔ نگه‌داشته‌شده رها نمی‌شود.
    if [ ! -f "${INST_MANIFEST}" ] && ! kept_data_marker_valid; then
        if [ -e "${INST_DIR}" ] || [ -e "${INST_UNIT_FILE}" ] || [ -e "${INST_ETC}" ]; then
            check_foreign_collision
        fi
        # Round 14: a recoverable own instance (manifest lost,
        # node.json+credential healthy) is an existing install,
        # not a connection to add to some gateway.
        if [ "${EXISTING:-0}" != "1" ] && find_panel_connection "${NAME}"; then
            if [ "${CONN_COUNT}" -gt 1 ]; then
                die "نود «${NAME}» روی چند gateway هست؛ gateway را مشخص کنید: install --gateway <نام-gateway> --name ${NAME}. چیزی تغییر نکرد و کد مصرف نشد."
            fi
            local conn_gateway="${CONN_GATEWAY}" conn_ip
            instance_paths "${conn_gateway}"
            conn_ip="$(manifest_get "${INST_MANIFEST}" ip)"
            if [ -n "${BIND_IP}" ] && [ "${BIND_IP}" != "${conn_ip}" ]; then
                die "نود «${NAME}» روی gateway «${conn_gateway}» با IP ${conn_ip} است، نه ${BIND_IP}. چیزی تغییر نکرد و کد مصرف نشد."
            fi
            add_or_join_connection "${conn_gateway}" "${NAME}"
            return 0
        fi
        local probe_ip="${BIND_IP}"
        if [ -z "${probe_ip}" ]; then
            resolve_bind_ip
            probe_ip="${BIND_IP}"
        fi
        if [ "${EXISTING:-0}" != "1" ] && find_instance_on_ip "${probe_ip}" "${NAME}"; then
            if [ "${FOUND_INSTANCE_COUNT}" -gt 1 ]; then
                die "روی IP ${probe_ip} چند نمونهٔ RMD ثبت شده است؛ gateway را مشخص کنید: install --gateway <نام-gateway> --name ${NAME}. چیزی تغییر نکرد و کد مصرف نشد."
            fi
            if ! { [ "${MODE_GIVEN}" = "1" ] && [ "${MODE}" = "standalone" ]; }; then
                ADD_TO_GATEWAY="${FOUND_INSTANCE}"
                add_or_join_connection "${FOUND_INSTANCE}" "${NAME}"
                return 0
            fi
        fi
        instance_paths "${NAME}"
        reset_panels
    fi
    check_foreign_collision
    if [ "${EXISTING}" = "1" ] && [ ! -f "${INST_CONFIG}" ]; then
        # Under the instance lock (round 15): recovery writes
        # node.json, so it must not race another operation;
        # dry-run only probes recoverability and writes nothing.
        acquire_installer_lock
        if [ "${DRY_RUN}" = "1" ]; then
            if recover_missing_node_config_probe; then
                info "dry-run: node.json نمونهٔ «${NAME}» نیست ولی credential اتصال‌ها (${RECOVER_CONN_NAMES}) سالم است و در نصب واقعی کانفیگ از همان‌ها بازسازی می‌شود؛ در dry-run هیچ فایلی نوشته نشد."
                load_recovered_panels_in_memory
            else
                die "dry-run: کانفیگ نود «${NAME}» پیدا نشد و اتصال‌هایش خودکار قابل بازسازی نیستند؛ هیچ فایلی تغییر نکرد. node.json را از بکاپ برگردانید و دوباره اجرا کنید؛ کد تازه نزنید."
            fi
        else
            recover_missing_node_config || true
        fi
    fi
    local cfg_snapshot
    cfg_snapshot="$(config_snapshot_hash)"
    load_panels
    if [ "${DRY_RUN}" = "1" ] && [ ! -f "${INST_CONFIG}" ] \
        && [ "${#RECOVER_NAMES_ARR[@]}" -gt 0 ]; then
        # load_panels reset the in-memory recovered panels;
        # restore them (still no file written).
        load_recovered_panels_in_memory
    fi
    TARGET_PANEL_NAME="${NAME}"
    if [ "${REINSTALL}" = "1" ] && [ "${#PANEL_NAMES[@]}" -gt 0 ]; then
        # در نصب مجدد اتصال هدف تازه‌ای نیست؛ بکاپ کد اتصال و برگشت
        # روی اولین اتصال موجود نمونه انجام می‌شود و بقیه در اسنپ‌شات
        # دادهٔ reinstall هستند.
        TARGET_PANEL_NAME="${PANEL_NAMES[0]}"
    fi

    # مقادیر نمونهٔ موجود حفظ می‌شود تا نصب دوباره idempotent باشد و هویت،
    # IP، دامنه، credential، داده و سرتیفیکیت نود بی‌دلیل عوض نشود.
    local old_mode="" old_ip="" manifest_src="${INST_MANIFEST}"
    # بعد از uninstall --keep-data فیلدهای نمونه در نشان keep-data است.
    [ "${KEPT_DATA}" = "1" ] && manifest_src="${INST_KEEP_DATA_FILE}"
    if [ "${EXISTING}" = "1" ]; then
        old_mode="$(manifest_get "${manifest_src}" mode)"
        [ -n "${old_mode}" ] || old_mode="$(config_string_field "${INST_CONFIG}" mode)"
        # node.json calls a standalone instance "dedicated";
        # the installer/manifest vocabulary is "standalone".
        [ "${old_mode}" = "dedicated" ] && old_mode="standalone"
        old_ip="$(manifest_get "${manifest_src}" ip)"
        [ -n "${old_ip}" ] || old_ip="$(config_string_field "${INST_CONFIG}" bind_ip)"
        if [ "${MODE_GIVEN}" != "1" ] && [ -n "${old_mode}" ]; then
            MODE="${old_mode}"
        fi
        if [ -z "${BIND_IP}" ] && [ -n "${old_ip}" ]; then
            BIND_IP="${old_ip}"; IP_SOURCE="existing"
        fi
        if [ "${DOMAIN_GIVEN}" != "1" ] && [ "${NO_DOMAIN}" != "1" ] && [ -z "${DOMAIN}" ]; then
            DOMAIN="$(manifest_get "${manifest_src}" domain)"
            [ -n "${DOMAIN}" ] || DOMAIN="$(config_string_field "${INST_CONFIG}" domain)"
        fi
        if [ -z "${PUBLIC_IP}" ]; then
            PUBLIC_IP="$(manifest_get "${manifest_src}" public_ip)"
            [ -n "${PUBLIC_IP}" ] || PUBLIC_IP="$(config_string_field "${INST_CONFIG}" public_ip)"
        fi
        INSTANCE_ID="$(manifest_get "${manifest_src}" instance_id)"
        if [ "${DISABLE_EXTRA_GIVEN}" != "1" ] \
            && [ "$(manifest_get "${manifest_src}" extra_ports)" = "disabled" ]; then
            DISABLE_EXTRA=1
        fi
        if [ "${RECOVERED_MANIFEST:-0}" = "1" ] \
            && [ "${DISABLE_EXTRA_GIVEN}" != "1" ] \
            && grep -Eq '"game_chat_tls_port"[[:space:]]*:[[:space:]]*-1' "${INST_CONFIG}" 2>/dev/null \
            && ! grep -q '"tls"' "${INST_CONFIG}" 2>/dev/null; then
            DISABLE_EXTRA=1
        fi
        if [ "${MEMORY_GIVEN}" != "1" ] && [ -n "$(manifest_get "${manifest_src}" memory_max)" ]; then
            MEMORY_MAX="$(manifest_get "${manifest_src}" memory_max)"
        fi
        if [ "${CPU_GIVEN}" != "1" ] && [ -n "$(manifest_get "${manifest_src}" cpu_quota)" ]; then
            CPU_QUOTA="$(manifest_get "${manifest_src}" cpu_quota)"
        fi
        validate_resource_limits \
            "$([ "${MEMORY_GIVEN}" = "1" ] && echo 0 || echo 1)" \
            "$([ "${CPU_GIVEN}" = "1" ] && echo 0 || echo 1)"
        # Bind IP changed without an explicit public IP: the old
        # public_ip is stale and must follow the new address.
        if [ -n "${old_ip}" ] && [ -n "${BIND_IP}" ] && [ "${BIND_IP}" != "${old_ip}" ] \
            && [ "${PUBLIC_IP}" = "${old_ip}" ]; then
            PUBLIC_IP="${BIND_IP}"
        fi
        if [ "${#PANEL_NAMES[@]}" -gt 1 ]; then
            MODE="gateway"
        fi
        if [ "${old_mode}" = "gateway" ] && [ "${MODE}" = "standalone" ] \
            && { [ "${#PANEL_NAMES[@]}" -gt 1 ] \
                 || { [ -d "${INST_DIR}/nodes" ] && [ -n "$(ls -A "${INST_DIR}/nodes" 2>/dev/null)" ]; }; }; then
            die "این gateway چند اتصال جدا دارد؛ تبدیل به standalone بدون حذف اتصال‌های دیگر ممکن نیست. چیزی تغییر نکرد و کد مصرف نشد."
        fi
        # standalone -> gateway ارتقای همان نمونه است (پورت‌ها همان‌اند و
        # اتصال اول با پنل/کد/کلید خودش می‌ماند)؛ برعکس فقط با یک اتصال.
        if [ "${PANEL_URL_GIVEN}" = "1" ] && panel_index "${NAME}" >/dev/null; then
            read_panel_url 1
            if [ "${PANEL_URL}" != "$(panel_url_of "${NAME}")" ]; then
                die "نود «${NAME}» از قبل به پنل خودش ($(panel_url_of "${NAME}")) ثبت شده است و با install به پنل دیگری منتقل نمی‌شود. چیزی تغییر نکرد و کد مصرف نشد؛ برای مشتری دیگر اسم نود تازه بدهید."
            fi
        fi
    fi
    if [ -z "${INSTANCE_ID}" ] && [ -f "${INST_CONFIG}" ]; then
        INSTANCE_ID="$(sed -n 's/.*"instance_id"[[:space:]]*:[[:space:]]*"\([A-Za-z0-9._-]*\)".*/\1/p' "${INST_CONFIG}" | head -n 1)"
    fi
    [ -n "${INSTANCE_ID}" ] || INSTANCE_ID="node-${NAME}-$(random_hex 8)"
    # Manifest-sourced identity fields validated before
    # preflight/prompts (round 13); BIND_IP may still be
    # resolved below, so only validate what is present.
    if [ -n "${BIND_IP}" ]; then
        valid_ipv4 "${BIND_IP}" \
            || die "IP ثبت‌شدهٔ نمونه در manifest معتبر نیست؛ چیزی تغییر نکرد و کد مصرف نشد. IP درست را با --ip بدهید."
    fi
    if [ -n "${PUBLIC_IP}" ]; then
        valid_ipv4 "${PUBLIC_IP}" \
            || die "IP عمومی ثبت‌شدهٔ نمونه در manifest معتبر نیست؛ چیزی تغییر نکرد و کد مصرف نشد."
    fi
    if [ -n "${DOMAIN}" ] && [ "${NO_DOMAIN}" != "1" ]; then
        valid_domain "${DOMAIN}" \
            || die "دامنهٔ ثبت‌شدهٔ نمونه در manifest معتبر نیست؛ چیزی تغییر نکرد و کد مصرف نشد."
    fi
    valid_instance_id "${INSTANCE_ID}" \
        || die "instance_id ثبت‌شدهٔ نمونه معتبر نیست؛ چیزی تغییر نکرد و کد مصرف نشد."

    [ -n "${BIND_IP}" ] || resolve_bind_ip
    [ -n "${IP_SOURCE}" ] || IP_SOURCE="manual"
    resolve_domain
    if [ -z "${PUBLIC_IP}" ]; then
        PUBLIC_IP="${BIND_IP}"
        if is_private_ipv4 "${BIND_IP}"; then
            warn "IP تشخیص‌داده‌شده خصوصی است (${BIND_IP})؛ اگر پشت NAT هستید، IP عمومی را با --public-ip بدهید و روی روتر/NAT پورت‌های $(nat_forward_text) را فوروارد کنید."
        fi
    fi

    # اول preflight فقط‌خواندنی؛ تعارض یعنی هیچ تغییری و کد مصرف نمی‌شود.
    run_preflight

    if [ "${DRY_RUN}" = "1" ]; then
        if [ "${REINSTALL}" = "1" ]; then
            ok "dry-run تمام شد: نمونهٔ «${NAME}» (${MODE}) روی ${BIND_IP} قابل نصب مجدد است."
            info "هیچ فایل یا سرویسی تغییر نکرد؛ هویت و اتصال‌ها و زمان باقی‌مانده دست نخورد و کد تازه‌ای لازم نیست."
            if [ "${NEW_TOKEN}" = "1" ]; then
                info "حالت توکن جدید: در اجرای واقعی برای هر اتصال تأییدشدهٔ نمونه از پنل خودش توکن تازه صادر و توکن قبلی باطل می‌شود؛ در dry-run هیچ توکنی صادر یا باطل نشد."
                info "برای نصب مجدد واقعی با توکن جدید: sudo bash install-rmd-node.sh reinstall --name ${NAME} --yes --new-token"
            else
                info "حالت پیش‌فرض: همان توکن قبلی نگه داشته می‌شود."
                info "برای نصب مجدد واقعی: sudo bash install-rmd-node.sh reinstall --name ${NAME} --yes"
            fi
            return 0
        fi
        ok "dry-run تمام شد: نمونهٔ «${NAME}» (${MODE}) روی ${BIND_IP} قابل نصب است."
        info "هیچ فایل یا سرویسی تغییر نکرد و کد یک‌بارمصرف پرسیده/مصرف نشد."
        info "برای نصب واقعی: sudo bash install-rmd-node.sh install --mode ${MODE} (اسم نود، آدرس پنل همان مشتری و کد همان مشتری پرسیده می‌شود)"
        return 0
    fi

    acquire_installer_lock
    require_config_unchanged "${cfg_snapshot}"
    # دانلود و بررسی checksum قبل از هر تغییری روی سرور.
    fetch_binary

    # پنل و کد فقط بعد از preflight موفق خوانده می‌شود. اتصال وصل‌شده کد
    # تازه نمی‌خواهد و کد اضافه ذخیره/مصرف نمی‌شود؛ اتصال‌های دیگر هم
    # در نصب دوباره دست نمی‌خورند.
    local have_code=0
    if [ "${REINSTALL}" = "1" ]; then
        # نصب مجدد هرگز کد یا آدرس پنل نمی‌پرسد و اتصال تازه‌ای به
        # panels[] اضافه نمی‌کند؛ همهٔ اتصال‌های موجود با همان پنل و
        # credential خودشان می‌مانند و join تازه‌ای ساخته نمی‌شود.
        JOIN_CODE=""; JOIN_CODE_FILE=""; PANEL_URL=""
    elif panel_index "${NAME}" >/dev/null && panel_joined "${NAME}"; then
        if [ -n "${JOIN_CODE}" ] || [ -n "${JOIN_CODE_FILE}" ]; then
            warn "نود «${NAME}» قبلاً به پنل خودش وصل شده است؛ کد داده‌شده ذخیره یا مصرف نمی‌شود."
        fi
        JOIN_CODE=""; JOIN_CODE_FILE=""
        PANEL_URL="$(panel_url_of "${NAME}")"
    elif panel_index "${NAME}" >/dev/null; then
        PANEL_URL="$(panel_url_of "${NAME}")"
        JOIN_PANEL_KNOWN=1
        read_join_code 0
        JOIN_PANEL_KNOWN=0
        [ -n "${JOIN_CODE}" ] && have_code=1
    else
        read_new_connection_inputs 0
        if [ -n "${PANEL_URL}" ]; then
            add_panel_entry "${NAME}" "${PANEL_URL}"
        fi
        [ -n "${JOIN_CODE}" ] && have_code=1
    fi

    # از اینجا تغییرات شروع می‌شود؛ فقط داخل همین نمونه.
    # فعال‌بودن سرویس قبلی ثبت می‌شود تا اگر daemon-reload/restart شکست
    # خورد، rollback همان سرویس قبلی را دوباره فعال کند و خاموش نماند.
    local was_active=0
    systemctl is-active --quiet "${INST_UNIT}" 2>/dev/null && was_active=1
    TXN_WAS_ACTIVE="${was_active}"; TXN_BACKUP_DIR=""
    arm_txn txn_rollback_install
    if ! id "${INST_USER}" >/dev/null 2>&1; then
        useradd --system --no-create-home --home-dir "${INST_DIR_REAL}" \
            --shell /usr/sbin/nologin "${INST_USER}" \
            || die "ساخت کاربر سیستمی ${INST_USER} ناموفق بود."
        CREATED_USER=1
        ok "کاربر سیستمی ${INST_USER} ساخته شد."
    fi

    # Round 13: instance root + bin root-owned (the daemon
    # user must not rename bin/ aside and plant a binary
    # root later executes); symlink tree refused.
    ensure_instance_dirs
    if [ "${KEPT_DATA}" = "1" ]; then
        # دادهٔ نگه‌داشته‌شده ممکن است مال uid کاربر حذف‌شده (purge) باشد؛
        # مالکیتش به کاربر نمونه برمی‌گردد تا credential خوانده شود.
        chown -R "${INST_USER}:${INST_USER}" "${INST_DIR}/data" \
            "${INST_DIR}/certs" "${INST_DIR}/logs" "${INST_DIR}/run" \
            2>/dev/null || true
    fi

    # بکاپ قبل از آپدیت، فقط فایل‌های همین نمونه. credential/data کپی
    # نمی‌شود و در rollback هم دست نمی‌خورد.
    local backup_dir=""
    if [ "${EXISTING}" = "1" ]; then
        # Required disk space BEFORE the snapshot and any stop
        # (round 8): snapshot files + .prev copy + new binary +
        # margin must fit, or nothing changes and the running
        # instance stays up.
        local _need_kb=65536 _f _kb _free_kb
        for _f in "${INST_DIR}/node.json" "${INST_DIR}/config.json" \
                  "${INST_DIR}/bin/rmd-node" "${INST_UNIT_FILE}" \
                  "${INST_UPDATE_UNIT_FILE}" "${INST_UPDATE_PATH_FILE}" \
                  "${INST_UPDATE_HELPER}" "${INST_CERT_FILE}" \
                  "${INST_KEY_FILE}" "${INST_MANIFEST}" \
                  "${INST_ENV_FILE}" "${TMP_BIN}"; do
            if [ -f "${_f}" ] && [ ! -L "${_f}" ]; then
                _kb="$(du -sk "${_f}" 2>/dev/null | awk '{print $1}')"
                case "${_kb}" in ''|*[!0-9]*) _kb=0 ;; esac
                _need_kb=$((_need_kb + _kb))
            fi
        done
        if [ "${REINSTALL}" = "1" ]; then
            # اسنپ‌شات دادهٔ rollback نصب مجدد هم جا می‌خواهد؛ کمبود
            # فضا قبل از هر تغییری و قبل از توقف سرویس معلوم می‌شود.
            local _data_dir
            while IFS= read -r _data_dir; do
                [ -d "${_data_dir}" ] || continue
                _kb="$(du -sk "${_data_dir}" 2>/dev/null | awk '{print $1}')"
                case "${_kb}" in ''|*[!0-9]*) _kb=0 ;; esac
                _need_kb=$((_need_kb + _kb))
            done <<EOF_REINSTALL_DISK
$(reinstall_data_dirs)
EOF_REINSTALL_DISK
        fi
        _free_kb="$(df -Pk "${INST_DIR}" 2>/dev/null | awk 'NR==2 {print $4}')"
        case "${_free_kb}" in
            ''|*[!0-9]*) warn "فضای آزاد دیسک خوانده نشد؛ ادامه با احتیاط." ;;
            *)
                if [ "${_free_kb}" -lt "${_need_kb}" ]; then
                    die "فضای آزاد دیسک برای بکاپ و آپدیت نمونه کافی نیست (حدود ${_need_kb}KB لازم، ${_free_kb}KB آزاد). چیزی تغییر نکرد و نمونهٔ در حال اجرا متوقف نشد؛ فضا آزاد کنید و دوباره اجرا کنید."
                fi ;;
        esac
        backup_dir="${INST_DIR}/backups/pre-update-$(date +%Y%m%d-%H%M%S)-$$"
        # Build the snapshot in a temp sibling and only arm the
        # transaction with it after backup_finish (COMPLETE
        # marker): an interrupt/full-disk mid-snapshot must never
        # restore a partial backup over the healthy config.
        # TXN_BACKUP_DIR stays empty until then, so the trap
        # rollback only restarts the untouched service.
        backup_begin "${backup_dir}"
        local snap="${BACKUP_TMP_DIR}"
        local f
        for f in node.json config.json; do
            if [ -f "${INST_DIR}/${f}" ]; then
                backup_copy_validated "${INST_DIR}/${f}" \
                    "${snap}/${f}" 0600 \
                    || { rm -rf "${snap}"; die "بکاپ قبل از آپدیت کامل نشد (${f} کپی نشد)؛ چیزی جایگزین نشد. فضای دیسک را بررسی کنید و دوباره اجرا کنید."; }
            fi
        done
        [ -f "${INST_CONFIG}" ] || : > "${snap}/node.json.absent"
        if [ -f "${INST_DIR}/bin/rmd-node" ]; then
            backup_copy_validated "${INST_DIR}/bin/rmd-node" \
                "${INST_DIR}/bin/rmd-node.prev" 0755 \
                || { rm -rf "${snap}"; die "بکاپ باینری فعلی کامل نشد؛ چیزی جایگزین نشد. فضای دیسک را بررسی کنید و دوباره اجرا کنید."; }
            sha256sum "${INST_DIR}/bin/rmd-node.prev" \
                | awk '{print $1}' > "${snap}/bin.sha256"
            chmod 0600 "${snap}/bin.sha256"
            : > "${snap}/bin.snapshot"
        else
            : > "${snap}/bin.absent"
        fi
        # یونیت اصلی و یونیت‌های update/helper هم با بود/نبودشان ثبت
        # می‌شوند: در نصب دوباره بعد از uninstall --keep-data هیچ‌کدام
        # نیستند و در نمونهٔ قدیمی ممکن است update/helper نباشد؛
        # rollback باید تازه‌ساخته‌ها را پاک و قبلی‌ها را برگرداند.
        snapshot_backup_file "${snap}" unit "${INST_UNIT_FILE}" \
            || { rm -rf "${snap}"; die "بکاپ قبل از آپدیت کامل نشد؛ چیزی جایگزین نشد. فضای دیسک را بررسی کنید."; }
        snapshot_backup_file "${snap}" update-unit \
            "${INST_UPDATE_UNIT_FILE}" \
            || { rm -rf "${snap}"; die "بکاپ قبل از آپدیت کامل نشد؛ چیزی جایگزین نشد. فضای دیسک را بررسی کنید."; }
        snapshot_backup_file "${snap}" update-path \
            "${INST_UPDATE_PATH_FILE}" \
            || { rm -rf "${snap}"; die "بکاپ قبل از آپدیت کامل نشد؛ چیزی جایگزین نشد. فضای دیسک را بررسی کنید."; }
        snapshot_backup_file "${snap}" update-helper \
            "${INST_UPDATE_HELPER}" \
            || { rm -rf "${snap}"; die "بکاپ قبل از آپدیت کامل نشد؛ چیزی جایگزین نشد. فضای دیسک را بررسی کنید."; }
        # Round 19: snapshot the binary checksum pin too.
        # write_update_units re-pins binary.sha256 to the NEW
        # binary; a rollback restoring only the old binary left
        # the root helper refusing it against the new pin.
        snapshot_backup_file "${snap}" binary-sha256 \
            "${INST_ETC}/binary.sha256" \
            || { rm -rf "${snap}"; die "بکاپ قبل از آپدیت کامل نشد؛ چیزی جایگزین نشد. فضای دیسک را بررسی کنید."; }
        # Node cert pair: ensure_node_certificate may regenerate
        # it below; rollback must bring the old pair back too.
        snapshot_backup_file "${snap}" node-crt "${INST_CERT_FILE}" \
            || { rm -rf "${snap}"; die "بکاپ قبل از آپدیت کامل نشد؛ چیزی جایگزین نشد. فضای دیسک را بررسی کنید."; }
        snapshot_backup_file "${snap}" node-key "${INST_KEY_FILE}" \
            || { rm -rf "${snap}"; die "بکاپ قبل از آپدیت کامل نشد؛ چیزی جایگزین نشد. فضای دیسک را بررسی کنید."; }
        if [ "${KEPT_DATA}" = "1" ]; then
            backup_copy_validated "${INST_KEEP_DATA_FILE}" \
                "${snap}/keep-data.prev" 0600 \
                || { rm -rf "${snap}"; die "بکاپ قبل از آپدیت کامل نشد؛ چیزی جایگزین نشد. فضای دیسک را بررسی کنید."; }
            : > "${snap}/manifest.absent"
        elif [ -f "${INST_MANIFEST}" ]; then
            backup_copy_validated "${INST_MANIFEST}" \
                "${snap}/manifest.prev" 0600 \
                || { rm -rf "${snap}"; die "بکاپ قبل از آپدیت کامل نشد؛ چیزی جایگزین نشد. فضای دیسک را بررسی کنید."; }
        else
            : > "${snap}/manifest.absent"
        fi
        if [ -f "${INST_ENV_FILE}" ]; then
            backup_copy_validated "${INST_ENV_FILE}" \
                "${snap}/node.env" 0600 \
                || { rm -rf "${snap}"; die "بکاپ قبل از آپدیت کامل نشد؛ چیزی جایگزین نشد. فضای دیسک را بررسی کنید."; }
        else
            : > "${snap}/node.env.absent"
        fi
        [ -d "${INST_ETC}" ] || : > "${snap}/etc.absent"
        local target_join_file
        target_join_file="$(panel_join_fs_file "${TARGET_PANEL_NAME}")"
        if [ -f "${target_join_file}" ]; then
            backup_copy_validated "${target_join_file}" \
                "${snap}/panel-join-code" 0600 \
                || { rm -rf "${snap}"; die "بکاپ قبل از آپدیت کامل نشد؛ چیزی جایگزین نشد. فضای دیسک را بررسی کنید."; }
        else
            : > "${snap}/panel-join-code.absent"
        fi
        backup_finish "${backup_dir}" \
            || { rm -rf "${snap}"; die "بکاپ قبل از آپدیت کامل نشد؛ چیزی جایگزین نشد. فضای دیسک را بررسی کنید."; }
        TXN_BACKUP_DIR="${backup_dir}"
        ok "بکاپ قبل از آپدیت گرفته شد: ${INST_DIR_REAL}/backups/ (محلی؛ ارسالش نکنید)"
        # کد اتصال از بکاپ‌های قدیمی scrub و هر نوع بکاپ به ۳ تای آخر
        # هرس می‌شود؛ بکاپ جاری تا پایان عملیات برای rollback می‌ماند.
        scrub_backups_join_codes "${backup_dir}"
        prune_backups pre-update "${backup_dir}"
        prune_backups pre-connection
        prune_backups pre-uninstall
    fi

    # Prove the old service stopped BEFORE config/join-code/
    # certificate/binary changes (round 9). The backup above is
    # read-only; from here the running process must not spend a
    # new join code under the old config or rewrite state.
    if [ "${EXISTING}" = "1" ] && [ "${was_active}" = "1" ] \
        && ! stop_verified "${INST_UNIT}"; then
        disarm_txn
        die "سرویس قبلی نمونه متوقف نشد؛ کانفیگ و کد اتصال و باینری تغییر نکرد و کد مصرف نشد. وضعیت را ببینید: bash install-rmd-node.sh status --name ${NAME}"
    fi
    if [ "${REINSTALL}" = "1" ]; then
        # اسنپ‌شات داده بعد از توقف اثبات‌شدهٔ سرویس و قبل از هر
        # تغییر کانفیگ/باینری گرفته می‌شود تا برگشت، داده و credential
        # و مصرف را هم دقیقاً به قبل برگرداند.
        if ! reinstall_snapshot_data; then
            restore_existing_backup "${backup_dir}"
            scrub_backups_join_codes
            if [ "${KEPT_DATA}" = "1" ]; then
                die "بکاپ دادهٔ نصب مجدد کامل نشد؛ نصب مجدد انجام نشد و دادهٔ نگه‌داشته‌شده و نشان آن سر جایشان ماندند و سرویس حذف‌شده برنگشت. فضای دیسک و مسیرهای دادهٔ نمونه را بررسی کنید و دوباره اجرا کنید."
            fi
            if [ "${was_active}" = "1" ]; then
                enable_or_warn "${INST_UNIT}"
                if systemctl restart "${INST_UNIT}" && service_stays_up; then
                    die "بکاپ دادهٔ نصب مجدد کامل نشد و نصب مجدد انجام نشد؛ نمونه به وضعیت قبلی خودش برگشت و الان فعال است و هویت و زمان باقی‌مانده دست نخورد. فضای دیسک و مسیرهای دادهٔ نمونه را بررسی کنید و دوباره اجرا کنید."
                fi
                die "بکاپ دادهٔ نصب مجدد کامل نشد و سرویس قبلی هم فعال نشد. بکاپ در ${INST_DIR_REAL}/backups/ هست؛ چیزی را دستی پاک نکنید. لاگ: bash install-rmd-node.sh logs --name ${NAME}"
            fi
            die "بکاپ دادهٔ نصب مجدد کامل نشد و نصب مجدد انجام نشد؛ نمونه به وضعیت قبلی خودش برگشت و چیزی تغییر نکرد. فضای دیسک و مسیرهای دادهٔ نمونه را بررسی کنید و دوباره اجرا کنید."
        fi
        ok "بکاپ دادهٔ نود برای برگشت خودکار گرفته شد (فقط تا پایان همین عملیات نگه داشته می‌شود تا کپی credential در بکاپ‌ها نماند)."
    fi
    if ! ensure_node_certificate; then
        if [ "${EXISTING}" = "1" ]; then
            restore_existing_backup "${backup_dir}"
            scrub_backups_join_codes
            if [ "${KEPT_DATA}" = "1" ]; then
                die "ساخت سرتیفیکیت ناموفق بود؛ نصب دوباره انجام نشد و دادهٔ نگه‌داشته‌شده و نشان آن سر جایشان ماندند و سرویس حذف‌شده برنگشت. علت را رفع کنید و نصب را با همان نام دوباره اجرا کنید."
            fi
            if [ "${was_active}" = "1" ]; then
                # سرویس قبلی برای این عملیات متوقف شده بود؛ برگشت
                # یعنی همان سرویس قبلی دوباره فعال شود، نه خاموش بماند.
                enable_or_warn "${INST_UNIT}"
                if systemctl restart "${INST_UNIT}" && service_stays_up; then
                    die "ساخت سرتیفیکیت ناموفق بود و نمونه به وضعیت قبلی خودش برگشت و الان فعال است؛ سرویس دیگری لمس نشد."
                fi
                die "ساخت سرتیفیکیت ناموفق بود و سرویس قبلی هم فعال نشد. بکاپ در ${INST_DIR_REAL}/backups/ هست؛ چیزی را دستی پاک نکنید. لاگ: bash install-rmd-node.sh logs --name ${NAME}"
            fi
            die "ساخت سرتیفیکیت ناموفق بود و نمونه به وضعیت قبلی خودش برگشت؛ سرویس دیگری لمس نشد."
        fi
        rollback_fresh
        die "ساخت سرتیفیکیت ناموفق بود و نصب تازه فقط با پاک‌کردن فایل‌های خودش برگشت؛ سرویس‌های دیگر دست‌نخورده ماندند."
    fi
    ensure_panel_dirs
    write_node_config "${INST_CONFIG}"
    ok "کانفیگ نود ساخته شد (bind دقیق روی ${BIND_IP}؛ دامنه: ${DOMAIN:-ندارد}؛ اتصال‌ها: ${#PANEL_NAMES[@]})."

    ensure_env_file
    migrate_legacy_env_code
    if [ "${have_code}" = "1" ]; then
        write_panel_join_code "${NAME}" "${JOIN_CODE}"
        JOIN_CODE=""
    fi
    scrub_join_code_env
    JOIN_STATE="$(derive_join_state)"
    write_manifest

    # جایگزینی اتمیک باینری همین نمونه؛ سرویس‌های دیگر لمس نمی‌شوند.
    # service already stop_verified above (round 9)
    local _bin_tmp
    _bin_tmp="$(mktemp "${INST_DIR}/bin/.rmd-node.XXXXXX")" \
        || die "binary temp failed; nothing replaced."
    cp -f "${TMP_BIN}" "${_bin_tmp}" \
        || { rm -f "${_bin_tmp}"; die "binary copy failed; nothing replaced."; }
    chmod 0755 "${_bin_tmp}"
    chown root:root "${_bin_tmp}" 2>/dev/null || true
    mv -f "${_bin_tmp}" "${INST_DIR}/bin/rmd-node"

    mkdir -p "${ROOT}/etc/systemd/system"
    local unit_tmp
    unit_tmp="$(mktemp "${ROOT}/etc/systemd/system/.rmd-node-unit.XXXXXX")" \
        || die "یونیت نمونه ساخته نشد؛ چیزی تغییر نکرد."
    write_unit "${unit_tmp}"
    fsync_path "${unit_tmp}"
    mv -f "${unit_tmp}" "${INST_UNIT_FILE}"
    write_update_units
    # Round 24/48: open exactly this node's inbound rules in
    # the host firewall (plain 53 UDP+TCP, relay 80/443 +
    # enabled game ports, DoT/DoH 853/8443;
    # ufw/firewalld/iptables/nftables, idempotent, no
    # flush/policy/other-port change, a foreign-owned port is
    # skipped and named). This runs on EVERY install shape:
    # --disable-extra-ports still needs 53/80/443 opened (the
    # old skip left exactly those closed). Failure never
    # rolls back a healthy install: the outcome is persisted
    # and reported to the panel, and the public probe keeps
    # ready honest.
    if [ "${FAKE_ROOT}" = "1" ]; then
        FW_OUTCOME="fake"
        info "fake-root: بازکردن فایروال نود در تست اجرا نمی‌شود."
    else
        # Round 29/48: report the rules that were ACTUALLY
        # needed and opened, from the status the binary just
        # persisted (firewall-status.json:
        # ok/ports/relay_ports/rules/backends/checked_at) --
        # not a hardcoded claim.
        _fw_started="$(date +%s)"
        if "${INST_DIR}/bin/rmd-node" node ensure-firewall -config "${INST_CONFIG}"; then
            _fw_rc=0
        else
            _fw_rc=1
        fi
        _fw_status_file="$(instance_data_fs_dir)/firewall-status.json"
        _fw_json=""
        [ -f "${_fw_status_file}" ] && _fw_json="$(cat "${_fw_status_file}" 2>/dev/null || true)"
        _fw_checked="$(printf '%s' "${_fw_json}" | sed -n 's/.*"checked_at"[[:space:]]*:[[:space:]]*\([0-9]*\).*/\1/p' | head -n 1)"
        case "${_fw_checked}" in ''|*[!0-9]*) _fw_checked=0 ;; esac
        if [ "${_fw_checked}" -lt $((_fw_started - 5)) ]; then
            # Stale or missing status: the binary did not record
            # this run, so claim nothing beyond its exit code.
            _fw_json=""
        fi
        FW_PORTS="$(printf '%s' "${_fw_json}" | sed -n 's/.*"ports"[[:space:]]*:[[:space:]]*\[\([0-9,[:space:]]*\)\].*/\1/p' | head -n 1 | tr -d '[:space:]' | sed 's/,/ و /g')"
        FW_RULES="$(printf '%s' "${_fw_json}" | sed -n 's/.*"rules"[[:space:]]*:[[:space:]]*\[\([^]]*\)\].*/\1/p' | head -n 1 | tr -d '"[:space:]' | sed 's/,/ و /g')"
        if [ "${_fw_rc}" -ne 0 ]; then
            FW_OUTCOME="failed"
            warn "بازکردن فایروال نود${FW_RULES:+ (${FW_RULES})} کامل نشد؛ نود نصب شد ولی تا بازشدن این پورت‌ها در فایروال سرور/ارائه‌دهنده، از بیرون وصل نمی‌شود. علت دقیق در پنل (نودها ← عملیات) دیده می‌شود."
        elif printf '%s' "${_fw_json}" | grep -q 'no input chain'; then
            FW_OUTCOME="none"
            info "فایروال این سرور ورودی را فیلتر نمی‌کند؛ برای پورت‌های نود (${FW_RULES}) قانونی لازم نبود و چیزی تغییر نکرد."
        elif [ -n "${FW_RULES}" ]; then
            FW_OUTCOME="opened"
            ok "فایروال نود باز شد: فقط ورودی ${FW_RULES}."
        else
            # Round 60: no fresh status = claim nothing.
            FW_OUTCOME="unknown"
            warn "وضعیت تازهٔ فایروال نود ثبت نشد؛ بازبودن پورت‌ها از این نصب تأیید نمی‌شود (جزئیات در پنل: نودها ← عملیات)."
        fi
    fi
    local should_start=0
    if node_joined || [ "${have_code}" = "1" ] || join_code_stored; then
        should_start=1
    fi
    # شکست daemon-reload نباید نمونهٔ قبلی را خاموش و نیمه‌کاره بگذارد:
    # باینری/یونیت/کانفیگ قبلی برمی‌گردد و سرویس قبلی دوباره فعال می‌شود
    # (حتی اگر reload باز هم شکست بخورد، systemd یونیت قبلیِ بارگذاری‌شده
    # را دارد و restart همان را با باینری قبلی بالا می‌آورد). نصب تازه
    # هم فقط فایل‌های خودش را پاک می‌کند.
    if ! systemctl daemon-reload; then
        if [ "${EXISTING}" = "1" ]; then
            warn "daemon-reload ناموفق بود؛ برگشت خودکار به وضعیت قبلی همین نمونه…"
            restore_existing_backup "${backup_dir}"
            scrub_backups_join_codes
            if [ "${KEPT_DATA}" = "1" ]; then
                # سرویس قبلی‌ای در کار نیست که دوباره فعال شود: یونیت و
                # etc تازه پاک و نشان keep-data برگشته است.
                die "نصب دوباره ناموفق بود (daemon-reload)؛ دادهٔ نگه‌داشته‌شده و نشان آن سر جایشان ماندند و سرویس حذف‌شده برنگشت. علت را از لاگ systemd بررسی کنید و نصب را با همان نام دوباره اجرا کنید."
            fi
            if [ "${was_active}" = "1" ] || [ "${should_start}" = "1" ]; then
                enable_or_warn "${INST_UNIT}"
                if systemctl restart "${INST_UNIT}" && service_stays_up; then
                    die "آپدیت ناموفق بود (daemon-reload) و نمونه به نسخهٔ قبلی برگشت و الان فعال است. باینری قبلی برگشت، ولی نسخهٔ جدید ممکن است پیش از شکست داده را تغییر داده باشد؛ بکاپ در ${INST_DIR_REAL}/backups/ هست، وضعیت نود را بررسی کنید و سرویس دیگری لمس نشد. لاگ: bash install-rmd-node.sh logs --name ${NAME}"
                fi
                die "آپدیت ناموفق بود (daemon-reload) و نسخهٔ قبلی هم فعال نشد. بکاپ در ${INST_DIR_REAL}/backups/ هست؛ چیزی را دستی پاک نکنید. لاگ: bash install-rmd-node.sh logs --name ${NAME}"
            fi
            die "آپدیت ناموفق بود (daemon-reload) و نمونه به وضعیت قبلی خودش برگشت؛ سرویس دیگری لمس نشد. لاگ: bash install-rmd-node.sh logs --name ${NAME}"
        fi
        rollback_fresh
        die "daemon-reload ناموفق بود و نصب تازه به‌طور کامل برگشت (فقط فایل‌های همین نمونه پاک شد؛ سرویس‌های دیگر دست‌نخورده ماندند). علت را از لاگ systemd بررسی کنید و دوباره اجرا کنید."
    fi
    if [ "${KEPT_DATA}" = "1" ]; then
        rm -f "$(instance_data_fs_dir)/rmd-node.update" \
              "$(instance_data_fs_dir)/update-staged.json" \
              "$(instance_data_fs_dir)/update-staged.json.failed" \
              "$(instance_data_fs_dir)/reinstall-request.json" \
              "$(instance_data_fs_dir)/reinstall-request.json.processing" \
              "$(instance_data_fs_dir)/reinstall-request.json.bad" \
              "$(instance_data_fs_dir)/reinstall-request.json.processing.bad" \
              "$(instance_data_fs_dir)/reinstall-result.json" \
              "$(instance_data_fs_dir)"/reinstall-result-*.json \
              "$(instance_data_fs_dir)/reinstall-cooldown.json"
    fi
    enable_or_warn "${INST_UPDATE_PATH_UNIT}"
    enable_or_warn "${INST_UPDATE_UNIT}"
    # Round 13: the watcher/helper are NOT started here.
    # This process still holds the instance lock, so the
    # helper queued behind it for its whole 240s flock wait
    # (the install appeared hung ~4 minutes) and then timed
    # out, losing the staged update. They start after the
    # install fully succeeded and the lock is released,
    # at the end of cmd_install.
    if [ "${should_start}" = "1" ]; then
        enable_or_warn "${INST_UNIT}"
        if ! systemctl restart "${INST_UNIT}" || ! service_stays_up; then
            if [ "${EXISTING}" = "1" ]; then
                warn "نسخهٔ جدید بالا نیامد؛ برگشت خودکار به وضعیت قبلی همین نمونه…"
                restore_existing_backup "${backup_dir}"
                scrub_backups_join_codes
                if [ "${KEPT_DATA}" = "1" ]; then
                    # سرویس قبلی‌ای در کار نیست که دوباره فعال شود:
                    # یونیت و etc تازه پاک و نشان keep-data برگشته است.
                    die "نصب دوباره ناموفق بود و سرویس بالا نیامد؛ دادهٔ نگه‌داشته‌شده و نشان آن سر جایشان ماندند و سرویس حذف‌شده برنگشت. لاگ: bash install-rmd-node.sh logs --name ${NAME} — علت را رفع کنید و نصب را با همان نام دوباره اجرا کنید."
                fi
                if systemctl restart "${INST_UNIT}" && service_stays_up; then
                    die "آپدیت ناموفق بود و نمونه به نسخهٔ قبلی برگشت و الان فعال است. باینری قبلی برگشت، ولی نسخهٔ جدید ممکن است پیش از شکست داده را تغییر داده باشد؛ بکاپ در ${INST_DIR_REAL}/backups/ هست، وضعیت نود را بررسی کنید و سرویس دیگری لمس نشد. لاگ: bash install-rmd-node.sh logs --name ${NAME}"
                fi
                die "آپدیت ناموفق بود و نسخهٔ قبلی هم بالا نیامد. بکاپ در ${INST_DIR_REAL}/backups/ هست؛ چیزی را دستی پاک نکنید. لاگ: bash install-rmd-node.sh logs --name ${NAME}"
            fi
            rollback_fresh
            die "سرویس نمونه شروع نشد و نصب تازه به‌طور کامل برگشت (فقط فایل‌های همین نمونه پاک شد؛ سرویس‌های دیگر دست‌نخورده ماندند). علت معمول: پورت در لحظهٔ شروع گرفته شده یا کد/اتصال outbound. preflight را دوباره اجرا کنید."
        fi
        wait_for_join "${NAME}"
        write_manifest
    else
        # بدون کد و بدون credential، سرویس را روشن نمی‌کنیم تا کرش‌لوپ
        # نسازد و سرویس کاربر نهایی هم فعال نشود.
        systemctl disable "${INST_UNIT}" >/dev/null 2>&1 || true
        JOIN_STATE="$(derive_join_state)"
        write_manifest
    fi
    if [ "${REINSTALL}" = "1" ] && ! reinstall_identity_preserved; then
        # سلامت پروسه کافی نیست: اگر هویت روی دیسک همان قبلی نیست
        # (instance_id یا اتصال‌ها یا credentialها عوض شده‌اند) نصب
        # مجدد موفق اعلام نمی‌شود و وضعیت قبلی کامل برمی‌گردد.
        warn "هویت نود بعد از نصب مجدد تأیید نشد؛ برگشت خودکار به وضعیت قبلی همین نمونه…"
        restore_existing_backup "${backup_dir}"
        scrub_backups_join_codes
        if [ "${KEPT_DATA}" = "1" ]; then
            die "نصب مجدد ناموفق بود و هویت نود تأیید نشد؛ دادهٔ نگه‌داشته‌شده و نشان آن سر جایشان ماندند و سرویس حذف‌شده برنگشت. چیزی را دستی پاک نکنید و وضعیت را با پشتیبانی بررسی کنید."
        fi
        if [ "${was_active}" = "1" ] || [ "${should_start}" = "1" ]; then
            enable_or_warn "${INST_UNIT}"
            if systemctl restart "${INST_UNIT}" && service_stays_up; then
                die "نصب مجدد ناموفق بود و هویت نود تأیید نشد؛ نمونه به وضعیت قبلی خودش برگشت و الان فعال است و زمان باقی‌مانده دست نخورد. بکاپ در ${INST_DIR_REAL}/backups/ هست؛ چیزی را دستی پاک نکنید. لاگ: bash install-rmd-node.sh logs --name ${NAME}"
            fi
            die "نصب مجدد ناموفق بود، هویت نود تأیید نشد و نسخهٔ قبلی هم فعال نشد. بکاپ در ${INST_DIR_REAL}/backups/ هست؛ چیزی را دستی پاک نکنید. لاگ: bash install-rmd-node.sh logs --name ${NAME}"
        fi
        die "نصب مجدد ناموفق بود و هویت نود تأیید نشد؛ نمونه به وضعیت قبلی خودش برگشت و زمان باقی‌مانده دست نخورد."
    fi
    if [ "${REINSTALL}" = "1" ] && [ "${NEW_TOKEN}" = "1" ]; then
        # صدور توکن جدید فقط حالا که نصب مجدد با همان هویت سالم بالا
        # آمده است: سرویس متوقف می‌شود تا agent با credential در حال
        # تعویض heartbeat نزند، باینری تازه با credential فعلی و کلید
        # هویت هر اتصال از پنل خودش توکن تازه می‌گیرد (همهٔ اتصال‌های
        # تأییدشدهٔ نمونه؛ وصل‌نشده/منتظر تأیید دست نمی‌خورد)، فایل‌ها
        # اتمیک عوض و چرخش سمت پنل نهایی می‌شود تا توکن قبلی باطل شود.
        # هویت و کاربران و مصرف و زمان باقی‌مانده سمت پنل دست نمی‌خورد.
        info "صدور توکن جدید برای اتصال‌های تأییدشدهٔ نمونهٔ «${NAME}» از پنل خودشان؛ توکن قبلی بعد از نهایی‌شدن چرخش باطل می‌شود و هویت و زمان باقی‌مانده حفظ می‌شود…"
        if [ "${should_start}" = "1" ] && ! stop_verified "${INST_UNIT}"; then
            warn "سرویس نود برای صدور توکن جدید متوقف نشد؛ برگشت خودکار به وضعیت قبلی همین نمونه…"
            restore_existing_backup "${backup_dir}"
            scrub_backups_join_codes
            if [ "${KEPT_DATA}" = "1" ]; then
                die "صدور توکن جدید انجام نشد و نصب مجدد برگشت؛ دادهٔ نگه‌داشته‌شده و توکن قبلی سر جایشان ماندند و سرویس حذف‌شده برنگشت. دوباره با همان دستور تلاش کنید: sudo bash install-rmd-node.sh reinstall --name ${NAME} --yes --new-token"
            fi
            if [ "${was_active}" = "1" ] || [ "${should_start}" = "1" ]; then
                enable_or_warn "${INST_UNIT}"
                systemctl restart "${INST_UNIT}" >/dev/null 2>&1 || true
                service_stays_up || true
            fi
            die "صدور توکن جدید انجام نشد؛ نصب مجدد برگشت و توکن قبلی و نود قبلی سالم ماندند و چیزی قفل نشد. دوباره با همان دستور تلاش کنید: sudo bash install-rmd-node.sh reinstall --name ${NAME} --yes --new-token"
        fi
        REINSTALL_ROTATION_STARTED=1
        local rotate_rc=0
        # Round 18: rotation shares the panel-reinstall deadline;
        # cap it so the health/rollback tail still fits.
        local rotate_budget=300
        case "${RMD_NODE_INSTALLER_DEADLINE_EPOCH:-}" in
            ''|*[!0-9]*) : ;;
            *)
                rotate_budget=$((RMD_NODE_INSTALLER_DEADLINE_EPOCH - $(date +%s) - 180))
                [ "${rotate_budget}" -gt 300 ] && rotate_budget=300
                [ "${rotate_budget}" -lt 30 ] && rotate_budget=30
                ;;
        esac
        if [ -n "${NEW_TOKEN_PANEL}" ]; then
            run_instance_binary_timeout "${rotate_budget}" node rotate-credential \
                -config "${INST_CONFIG}" -panel "${NEW_TOKEN_PANEL}" \
                || rotate_rc=$?
        else
            run_instance_binary_timeout "${rotate_budget}" node rotate-credential \
                -config "${INST_CONFIG}" || rotate_rc=$?
        fi
        case "${rotate_rc}" in
            0)
                ROTATION_DONE=1
                ok "توکن جدید صادر و نصب شد و توکن قبلی باطل شد؛ تأیید دوباره در پنل لازم نیست."
                ;;
            3)
                # چرخش سمت پنل نهایی شده ولی تأیید کامل گرفته نشد:
                # فایل فعلی همان توکن معتبر پنل است؛ برگرداندن
                # اسنپ‌شات (توکن قبلی) نود را قفل می‌کند، پس داده
                # می‌ماند و فقط سلامت سرویس با توکن جدید بررسی می‌شود.
                ROTATION_DONE=1
                ROTATION_UNVERIFIED=1
                REINSTALL_KEEP_DATA_ON_ROLLBACK=1
                warn "توکن جدید صادر و نصب شد ولی تأیید نهایی چرخش از پنل گرفته نشد؛ نود با همان توکن جدید وصل می‌شود و قفل نمی‌شود."
                ;;
            124|12[89]|13[0-9]|14[0-9]|15[0-9]|16[0-9]|17[0-9]|18[0-9]|19[0-9]|2[0-9][0-9])
                # Round 19: timeout (124) or death by signal
                # (128+n: OOM SIGKILL=137, SIGTERM=143, ...).
                # The rotate process may have been killed AFTER
                # the panel committed and the new credential file
                # landed, but before it could report — outcome
                # unknown, not a definite failure. Restoring the
                # snapshot would resurrect the revoked old token
                # and lock the node out, so current data stays
                # exactly as exit 3 and only service/identity
                # health is checked below. (A definite failure
                # still exits 1 — including
                # ErrRotationRestoreFailed, where the panel
                # aborted and the snapshot's old token is the
                # valid one — and takes the snapshot path.)
                ROTATION_UNKNOWN=1
                ROTATION_UNVERIFIED=1
                REINSTALL_KEEP_DATA_ON_ROLLBACK=1
                warn "صدور توکن جدید وسط کار قطع شد (timeout یا کشته‌شدن پروسه، کد ${rotate_rc}) و نتیجه‌اش نامشخص است: ممکن است چرخش در پنل نهایی شده باشد. برای قفل‌نشدن نود، داده و فایل توکن فعلی دست‌نخورده ماند و اسنپ‌شات توکن قبلی برگردانده نشد؛ سرویس با همان فایل فعلی بالا می‌آید و وصل می‌شود."
                ;;
            *)
                # شکست قطعی صدور (خروج ۱/۲، ازجمله
                # ErrRotationRestoreFailed که پنل چرخش را لغو کرده
                # و توکن اسنپ‌شات معتبر است): باینری تازه چرخش را
                # خودش برگردانده و توکن قبلی معتبر مانده است؛ حالا
                # کل نصب مجدد هم کامل برمی‌گردد تا نود قبلی با
                # توکن قبلی سالم بماند.
                warn "صدور توکن جدید ناموفق بود؛ برگشت کامل به نود قبلی با همان توکن قبلی…"
                restore_existing_backup "${backup_dir}"
                scrub_backups_join_codes
                if [ "${KEPT_DATA}" = "1" ]; then
                    die "صدور توکن جدید ناموفق بود و نصب مجدد کامل برگشت؛ دادهٔ نگه‌داشته‌شده و توکن قبلی سر جایشان ماندند، سرویس حذف‌شده برنگشت و چیزی قفل نشد. علت در پیام بالا است؛ بعد از رفع آن دوباره بزنید: sudo bash install-rmd-node.sh reinstall --name ${NAME} --yes --new-token — یا با همان توکن قبلی: sudo bash install-rmd-node.sh reinstall --name ${NAME} --yes"
                fi
                if [ "${was_active}" = "1" ] || [ "${should_start}" = "1" ]; then
                    enable_or_warn "${INST_UNIT}"
                    if systemctl restart "${INST_UNIT}" && service_stays_up; then
                        die "صدور توکن جدید ناموفق بود و نصب مجدد کامل برگشت؛ نود قبلی با همان توکن قبلی سالم و فعال است، زمان باقی‌مانده دست نخورد و چیزی قفل نشد. علت در پیام بالا است؛ بعد از رفع آن دوباره بزنید: sudo bash install-rmd-node.sh reinstall --name ${NAME} --yes --new-token — یا با همان توکن قبلی: sudo bash install-rmd-node.sh reinstall --name ${NAME} --yes"
                    fi
                    die "صدور توکن جدید ناموفق بود و نصب مجدد برگشت، ولی سرویس قبلی فعال نشد؛ توکن قبلی معتبر مانده و بکاپ در ${INST_DIR_REAL}/backups/ هست و چیزی را دستی پاک نکنید. لاگ: bash install-rmd-node.sh logs --name ${NAME}"
                fi
                die "صدور توکن جدید ناموفق بود و نصب مجدد کامل برگشت؛ توکن قبلی و نود قبلی سالم ماندند و زمان باقی‌مانده دست نخورد."
                ;;
        esac
        # سرویس با توکن جدید بالا می‌آید و سلامت هویتی دوباره بررسی
        # می‌شود؛ موفقیت فقط بعد از این اعلام می‌شود.
        if [ "${should_start}" = "1" ]; then
            enable_or_warn "${INST_UNIT}"
            if ! systemctl restart "${INST_UNIT}" \
                || ! service_stays_up \
                || ! reinstall_identity_preserved; then
                # Round 19: after a killed rotate the token state
                # is unknown — never claim the new token is the
                # valid one; current data stays either way.
                local token_state_fa="توکن جدید معتبر و توکن قبلی باطل است"
                if [ "${ROTATION_UNKNOWN}" = "1" ]; then
                    token_state_fa="نتیجهٔ صدور توکن جدید نامشخص است و داده و فایل توکن فعلی نگه داشته شد تا نود قفل نشود"
                fi
                warn "سرویس با فایل توکن فعلی سالم بالا نیامد؛ برگشت باینری/یونیت/کانفیگ قبلی با همان دادهٔ فعلی…"
                REINSTALL_KEEP_DATA_ON_ROLLBACK=1
                restore_existing_backup "${backup_dir}"
                scrub_backups_join_codes
                if [ "${KEPT_DATA}" = "1" ]; then
                    die "نصب مجدد سالم بالا نیامد و به وضعیت قبلی برگشت؛ ${token_state_fa} و در دادهٔ نگه‌داشته‌شده مانده است. برای برگرداندن سرویس بزنید: sudo bash install-rmd-node.sh reinstall --name ${NAME} --yes — چیزی را دستی پاک نکنید. لاگ: bash install-rmd-node.sh logs --name ${NAME}"
                fi
                enable_or_warn "${INST_UNIT}"
                if systemctl restart "${INST_UNIT}" && service_stays_up; then
                    die "نصب مجدد سالم بالا نیامد و نسخهٔ قبلی با همان دادهٔ فعلی برگشت و الان فعال است؛ ${token_state_fa} و زمان باقی‌مانده دست نخورد. لاگ: bash install-rmd-node.sh logs --name ${NAME}"
                fi
                die "نصب مجدد سالم بالا نیامد و نسخهٔ قبلی هم فعال نشد؛ ${token_state_fa} و بکاپ در ${INST_DIR_REAL}/backups/ هست و چیزی را دستی پاک نکنید. لاگ: bash install-rmd-node.sh logs --name ${NAME}"
            fi
            wait_for_join "${NAME}"
            write_manifest
        fi
    fi
    if [ "${REINSTALL}" = "1" ]; then
        # موفقیت تأیید شد: اسنپ‌شات داده پاک می‌شود تا کپی credential
        # در بکاپ‌ها نماند؛ بکاپ معمول قبل از آپدیت سر جایش است.
        reinstall_discard_data_snapshot
    fi
    # نصب کاملاً موفق شد (daemon-reload و restart/سلامت یا خاموش‌ماندن
    # عمدی بدون کد): حالا نشان keep-data دیگر لازم نیست و پاک می‌شود.
    rm -f "${INST_KEEP_DATA_FILE}"
    # نصب موفق: کد اتصال از همهٔ بکاپ‌ها scrub و بکاپ‌ها هرس می‌شوند.
    scrub_backups_join_codes
    prune_backups pre-update
    prune_backups pre-connection
    prune_backups pre-uninstall
    disarm_txn
    # Install succeeded: release the instance lock FIRST,
    # then start the staged-update watcher and apply any
    # staged update left from before (power cut, failed
    # helper) right now (round 13 ordering).
    release_installer_lock
    # Panel reinstall: the helper ancestor still holds the lock
    # and queues the update unit itself after writing the result;
    # starting it here would block on that lock for its whole wait.
    if [ "${RMD_NODE_SKIP_UPDATE_WATCHER_START:-}" != "1" ]; then
        systemctl start "${INST_UPDATE_PATH_UNIT}" >/dev/null 2>&1 || true
    fi
    if [ "${RMD_NODE_SKIP_UPDATE_WATCHER_START:-}" != "1" ] && staged_update_ready; then
        if ! systemctl start "${INST_UPDATE_UNIT}" >/dev/null 2>&1; then
            warn "آپدیت آمادهٔ قبلی اعمال نشد و به نسخهٔ سالم برگشت؛ جزئیات: journalctl -u ${INST_UPDATE_UNIT} -n 50 --no-pager"
        fi
    fi

    echo
    if [ "${REINSTALL}" = "1" ]; then
        ok "نصب مجدد نمونهٔ «${NAME}» تمام شد (حالت: ${MODE}): باینری و سرویس و فایل‌ها از نو نصب شدند و هویت نود حفظ شد."
        if [ "${ROTATION_UNKNOWN}" = "1" ]; then
            warn "  اتصال به همان پنل(ها)، کاربران و IPهای ثبت‌شده، مصرف و زمان باقی‌مانده دست نخورد؛ ولی صدور توکن جدید وسط کار قطع شد و نتیجه‌اش نامشخص ماند: داده و فایل توکن فعلی نگه داشته شد تا نود قفل نشود و ثبت یا تأیید تازه‌ای در پنل ساخته نشد. وضعیت اتصال را در پنل خودتان بررسی کنید."
        elif [ "${ROTATION_DONE}" = "1" ]; then
            info "  اتصال به همان پنل(ها)، کاربران و IPهای ثبت‌شده، مصرف و زمان باقی‌مانده دست نخورد؛ توکن جدید صادر شد و توکن قبلی باطل شد و ثبت یا تأیید تازه‌ای در پنل ساخته نشد."
        else
            info "  اتصال به همان پنل(ها)، کاربران و IPهای ثبت‌شده، مصرف و زمان باقی‌مانده دست نخورد؛ همان توکن قبلی نگه داشته شد، کد اتصال تازه لازم نبود و ثبت یا تأیید تازه‌ای در پنل ساخته نشد."
        fi
    else
        ok "نصب نمونهٔ «${NAME}» تمام شد (حالت: ${MODE})."
    fi
    info "  IP نود: ${BIND_IP} (${IP_SOURCE}) | دامنه: ${DOMAIN:-ندارد} | DNS: 53 (UDP/TCP) | HTTP: 80 | HTTPS/SNI: 443"
    if [ "${DISABLE_EXTRA}" = "1" ]; then
        info "  پورت‌های اضافه خاموش‌اند؛ بعد از تأیید فقط 53/80/443 گرفته می‌شود."
    elif [ "${CERT_READY}" = "1" ]; then
        info "  پورت‌های اضافهٔ همین IP بعد از تأیید: 853 (DoT)، 8443 (DoH)، 5222 (چت بازی XMPP)، 5223 (چت بازی TLS)، 2099 (Riot RTM)، 8393 (Riot patcher)، 3478/3479/3480/8080 (پلی‌استیشن)؛ نصاب ورودی همهٔ پورت‌های فعال نود (53 و relay و DoT/DoH) را در فایروال همین سرور باز می‌کند (نتیجه‌اش پایین آمده). برای فقط 53/80/443 با --disable-extra-ports نصب کنید."
    else
        info "  DoT/DoH خاموش است؛ پورت‌های بازی همین IP بعد از تأیید: 5222 (چت بازی XMPP)، 5223 (چت بازی TLS)، 2099 (Riot RTM)، 8393 (Riot patcher)، 3478/3479/3480/8080 (پلی‌استیشن)؛ برای فقط 53/80/443 با --disable-extra-ports نصب کنید."
    fi
    info "  پوشه: ${INST_DIR_REAL} | سرویس: ${INST_UNIT} | کاربر: ${INST_USER}"
    info "  سقف منابع: حافظه ${MEMORY_MAX}، CPU ${CPU_QUOTA}"
    local pi
    for pi in "${!PANEL_NAMES[@]}"; do
        info "  اتصال «${PANEL_NAMES[$pi]}» | پنل خودش: ${PANEL_URLS[$pi]} | وضعیت: $(panel_state "${PANEL_NAMES[$pi]}")"
    done
    if [ "${REINSTALL}" = "1" ]; then
        if [ "${ROTATION_UNKNOWN}" = "1" ] && [ "${should_start}" = "1" ]; then
            warn "سرویس نود با همان هویت قبلی و فایل توکن فعلی بالا آمد و سلامت هویتی آن تأیید شد؛ نتیجهٔ صدور توکن جدید نامشخص ماند و تأیید دوباره در پنل لازم نیست."
        elif [ "${ROTATION_DONE}" = "1" ] && [ "${should_start}" = "1" ]; then
            ok "سرویس نود با همان هویت قبلی و توکن جدید بالا آمد و سلامت هویتی آن تأیید شد؛ تأیید دوباره در پنل لازم نیست."
        elif [ "${should_start}" = "1" ] \
            && printf '%s' "${REINSTALL_EXPECTED_PANELS}" \
                | awk -F '\t' '$3 == 1 { found = 1 } END { exit !found }'; then
            ok "سرویس نود با همان هویت قبلی بالا آمد و سلامت هویتی آن تأیید شد؛ تأیید دوباره در پنل لازم نیست."
        elif [ "${should_start}" = "1" ]; then
            ok "سرویس نود بالا آمد و اتصال قبلی با همان کد ذخیره‌شدهٔ خودش ادامه پیدا کرد؛ کد تازه لازم نیست و منتظر تأیید مدیر در پنل خودتان بمانید."
        else
            warn "فایل‌ها و سرویس از نو نصب شدند، ولی این نود هنوز به هیچ پنلی وصل نیست و سرویس کاربر نهایی فعال نیست؛ نصب مجدد اتصال یا کد تازه نمی‌سازد. برای اتصال اول با کد پنل خودتان: sudo bash install-rmd-node.sh join --name ${NAME}"
        fi
    else
        info "  نود تازه روی همین سرور: sudo bash install-rmd-node.sh install (اسم نود، آدرس پنل همان مشتری و کد همان مشتری پرسیده می‌شود و اتصال جدا به همین درگاه مشترک اضافه می‌شود؛ درگاه فقط پورت‌های مشترک را شریک می‌کند)"
        if panel_index "${NAME}" >/dev/null; then
            print_join_state "$(panel_state "${NAME}")" "${NAME}"
        else
            print_join_state "${JOIN_STATE}" "${NAME}"
        fi
    fi
    # Round 29/48: the summary repeats THIS run's real
    # firewall outcome with the exact rule list; it used to
    # claim only 853/8443 were opened and 53/80/443 were the
    # operator's problem. The provider firewall (outside this
    # host) and any NAT forwarding stay the operator's.
    case "${FW_OUTCOME}" in
        opened)
            info "  نصب‌کننده فقط ورودی ${FW_RULES:-پورت‌های فعال نود} را در فایروال همین سرور باز کرد (بدون flush و بدون تغییر سیاست و پورت اضافه)؛ فایروال ارائه‌دهنده و فوروارد NAT روی IP ${BIND_IP} با خودتان است (پورت‌ها: $(nat_forward_text)) و پورت مدیریتی ورودی وجود ندارد." ;;
        none)
            info "  فایروال این سرور ورودی را فیلتر نمی‌کند و قانونی لازم نبود؛ فایروال ارائه‌دهنده و فوروارد NAT روی IP ${BIND_IP} با خودتان است (پورت‌ها: $(nat_forward_text)) و پورت مدیریتی ورودی وجود ندارد." ;;
        failed)
            warn "  بازکردن فایروال نود${FW_RULES:+ (${FW_RULES})} کامل نشد و هنوز باز نشده است؛ علت در پنل (نودها ← عملیات). فایروال ارائه‌دهنده و فوروارد NAT روی IP ${BIND_IP} هم با خودتان است (پورت‌ها: $(nat_forward_text)) و پورت مدیریتی ورودی وجود ندارد." ;;
        fake)
            info "  fake-root: فایروال در تست دست نخورد؛ پورت‌های نود روی IP ${BIND_IP} با خودتان است (پورت‌ها: $(nat_forward_text))." ;;
        *)
            info "  وضعیت بازشدن فایروال نود در این اجرا ثبت نشد؛ در پنل (نودها ← عملیات) بررسی کنید. فایروال ارائه‌دهنده و فوروارد NAT روی IP ${BIND_IP} با خودتان است (پورت‌ها: $(nat_forward_text))." ;;
    esac
    info "  وضعیت: bash install-rmd-node.sh status --name ${NAME} | مصرف: bash install-rmd-node.sh usage (لیست شماره‌دار) | لاگ: bash install-rmd-node.sh logs --name ${NAME}"
    info "  سرویس‌های دیگر این سرور دست‌نخورده ماندند."
}

# آپدیت آماده‌شده از پنل: agent باینری را با بررسی SHA-256 در data
# نمونه آماده می‌کند؛ اعمال فقط اینجاست: بکاپ باینری فعلی، تعویض،
# restart فقط همین نمونه، بررسی سلامت و rollback خودکار در خطا.
staged_update_ready() {
    local data_fs
    data_fs="$(instance_data_fs_dir)"
    [ -f "${data_fs}/rmd-node.update" ] && \
        [ -f "${data_fs}/update-staged.json" ]
}

# Manual apply delegates to the same Go applier the root helper
# runs (expiry, anti-downgrade, checksum, ELF, health, rollback
# are identical — no second bash implementation to drift). The
# current binary is verified against the root checksum record
# and executed from a copy in the root-only etc dir, exactly
# like the helper.
apply_staged_update() {
    local bin="${INST_DIR}/bin/rmd-node"
    local record="${INST_ETC}/binary.sha256"
    [ -f "${bin}" ] || die "باینری فعلی نمونه پیدا نشد؛ آپدیت اعمال نشد."
    local want pending got
    want="$(sed -n '1p' "${record}" 2>/dev/null | tr -d '[:space:]')"
    pending="$(sed -n '2p' "${record}" 2>/dev/null | tr -d '[:space:]')"
    case "${pending}" in
        pending:*) pending="${pending#pending:}" ;;
        "") : ;;
        *) die "رکورد checksum باینری نمونه معتبر نیست؛ آپدیت اعمال نشد." ;;
    esac
    case "${want}" in
        *[!0-9a-f]*|"")
            die "رکورد checksum باینری نمونه نیست یا معتبر نیست؛ برای نصب دوبارهٔ helper و ثبت checksum اول update نصب‌کننده را بزنید: sudo bash install-rmd-node.sh update --name ${NAME} — آپدیت آماده دست‌نخورده ماند." ;;
    esac
    [ "${#want}" -eq 64 ] \
        || die "رکورد checksum باینری نمونه معتبر نیست؛ آپدیت اعمال نشد."
    if [ -n "${pending}" ]; then
        case "${pending}" in *[!0-9a-f]*) die "رکورد checksum باینری نمونه معتبر نیست؛ آپدیت اعمال نشد." ;; esac
        [ "${#pending}" -eq 64 ] \
            || die "رکورد checksum باینری نمونه معتبر نیست؛ آپدیت اعمال نشد."
    fi
    if [ -L "${INST_ETC}" ] || [ -L "${bin}" ] \
        || [ -L "${INST_DIR}" ] || [ -L "${INST_DIR}/bin" ]; then
        die "مسیر باینری نمونه symlink است و به‌عنوان root اجرا نشد؛ چیزی تغییر نکرد."
    fi
    mkdir -p "${INST_ETC}"
    local copy="${INST_ETC}/.apply-bin" copy_tmp
    copy_tmp="$(mktemp "${INST_ETC}/.apply-bin.XXXXXX")" \
        || die "کپی باینری فعلی برای اعمال آپدیت ساخته نشد؛ چیزی تغییر نکرد."
    cp -f "${bin}" "${copy_tmp}" \
        || { rm -f "${copy_tmp}"; die "کپی باینری فعلی برای اعمال آپدیت ساخته نشد؛ چیزی تغییر نکرد."; }
    chmod 0755 "${copy_tmp}"
    got="$(sha256sum "${copy_tmp}" | awk '{print $1}')"
    if [ "${got}" != "${want}" ] && [ "${got}" != "${pending}" ]; then
        rm -f "${copy_tmp}"
        die "باینری نصب‌شده با رکورد checksum روت نمی‌خواند و به‌عنوان root اجرا نشد؛ با update نصب‌کننده باینری را دوباره نصب و ثبت کنید: sudo bash install-rmd-node.sh update --name ${NAME}"
    fi
    mv -f "${copy_tmp}" "${copy}"
    info "اعمال آپدیت آمادهٔ نمونهٔ «${NAME}» با همان منطق helper خودکار (بررسی انقضا/عدم دانگرید/checksum/سلامت و rollback)…"
    local rc=0
    RMD_NODE_LOCK_HELD=1 \
    RMD_NODE_BINARY_PATH="${INST_DIR_REAL}/bin/rmd-node" \
    RMD_NODE_BINARY_SHA_RECORD="${INST_ETC_REAL}/binary.sha256" \
        "${copy}" node apply-staged-update \
        -config "${INST_CONFIG}" -unit "${INST_UNIT}" || rc=$?
    if [ "${rc}" -eq 0 ]; then
        # The Go applier already re-pinned the root checksum
        # record to the binary it installed (or rolled back to).
        ok "آپدیت آماده اعمال شد و نمونه سالم است؛ باینری قبلی در bin/rmd-node.prev ماند."
        return 0
    fi
    die "اعمال آپدیت آماده ناموفق بود (کد ${rc})؛ جزئیات بالا و لاگ نمونه: bash install-rmd-node.sh logs --name ${NAME} — اگر rollback انجام شده باشد نسخهٔ قبلی برگشته است."
}

# restart/update پروسهٔ درگاه مشترک است؛ اسم اتصال هم پذیرفته می‌شود و
# به نمونهٔ gateway خودش می‌رسد، ولی اتصال‌ها و پنل‌ها عوض نمی‌شوند.
resolve_process_instance() {
    if [ -n "${GATEWAY}" ]; then
        valid_name "${GATEWAY}" || die "نام gateway معتبر نیست."
        info "نود «${NAME}» روی gateway «${GATEWAY}» است؛ فقط پروسهٔ درگاه مشترک restart/update می‌شود و پنل و کد و کلید هر اتصال جدا می‌ماند."
        NAME="${GATEWAY}"
        GATEWAY=""
        return 0
    fi
    instance_paths "${NAME}"
    [ -f "${INST_MANIFEST}" ] && return 0
    if find_panel_connection "${NAME}"; then
        if [ "${CONN_COUNT}" -gt 1 ]; then
            die "نود «${NAME}» روی چند gateway هست؛ gateway را با --gateway مشخص کنید."
        fi
        info "نود «${NAME}» روی gateway «${CONN_GATEWAY}» است؛ فقط پروسهٔ درگاه مشترک restart/update می‌شود و پنل و کد و کلید هر اتصال جدا می‌ماند."
        NAME="${CONN_GATEWAY}"
    fi
}

cmd_restart() {
    require_root
    valid_name "${NAME}" || die "نام نمونه معتبر نیست."
    resolve_process_instance
    instance_paths "${NAME}"
    [ -f "${INST_MANIFEST}" ] || die "نمونه‌ای با نام «${NAME}» پیدا نشد."
    acquire_installer_lock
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
    resolve_process_instance
    instance_paths "${NAME}"
    [ -f "${INST_MANIFEST}" ] || die "نمونه‌ای با نام «${NAME}» پیدا نشد؛ اول install کنید."
    acquire_installer_lock
    load_panels
    local _mem_given="${MEMORY_MAX}" _cpu_given="${CPU_QUOTA}"
    load_manifest_fields
    [ "${MEMORY_GIVEN}" = "1" ] && MEMORY_MAX="${_mem_given}"
    [ "${CPU_GIVEN}" = "1" ] && CPU_QUOTA="${_cpu_given}"
    IP_SOURCE="existing"
    info "آپدیت نمونهٔ «${NAME}» (حالت ${MODE}، IP ${BIND_IP})؛ فقط همین نمونه لمس می‌شود، همهٔ اتصال‌ها با پنل و کد و کلید خودشان حفظ می‌شوند و کد تازه لازم نیست."
    if staged_update_ready; then
        apply_staged_update
        return 0
    fi
    cmd_install
}

# ------------------------------------------------------------------------------
# reinstall: نصب مجدد نود نصب‌شده برای خریدار (دستور آمادهٔ فروشنده روی
# سرور خودش زده می‌شود). روی همان مسیر نصب درجا (cmd_install) سوار است —
# preflight پورت، دانلود با checksum، بکاپ، جایگزینی اتمیک باینری/یونیت،
# سلامت هویتی و rollback — با سه تفاوت: نمونه خودکار پیدا می‌شود، هیچ
# کد/آدرس پنل تازه‌ای گرفته و هیچ اتصال/join تازه‌ای ساخته نمی‌شود، و
# حفظ هویت بعد از restart صریحاً بررسی می‌شود. چون ثبت تازه‌ای سمت پنل
# ساخته نمی‌شود، زمان باقی‌مانده و حجم و مصرف و کاربران خریدار دست
# نمی‌خورد. همین مسیر از دکمهٔ «نصب مجدد نود» داخل پنل هم شروع می‌شود:
# درخواست با heartbeat به نود می‌رسد، agent کاربرمحدود آن را با dedupe
# به helper ریشه‌ای همین نمونه می‌دهد و helper نصاب رسمی را با همین
# reinstall اجرا می‌کند؛ تعارض پورت/خطای محلی در preflight همین مسیر
# دیده و نتیجهٔ صادقانه (موفق/ناموفق/برگشت) به پنل گزارش می‌شود.
# ------------------------------------------------------------------------------
REINSTALL_INSTALL_COMMAND='curl -fsSL https://github.com/RMDxRambod/RMD-Panel/releases/latest/download/install-rmd-node.sh | sudo bash -s -- install'

# نمونه‌های قابل نصب مجدد روی این سرور: manifest نصب‌شده یا نشان
# keep-data (سرویس حذف شده ولی کانفیگ و داده و credential مانده است).
# خروجی: نام<TAB>manifest|keep-data
scan_reinstall_candidates() {
    local dir iname
    for dir in "${ROOT}"/opt/rmd-node-*; do
        [ -d "${dir}" ] || continue
        if [ -f "${dir}/.rmd-node-instance" ]; then
            iname="$(manifest_get "${dir}/.rmd-node-instance" name)"
            if valid_name "${iname}" \
                && [ "${dir}" = "${ROOT}/opt/rmd-node-${iname}" ]; then
                printf '%s\tmanifest\n' "${iname}"
            else
                iname="$(basename "${dir}")"
                iname="${iname#rmd-node-}"
                if valid_name "${iname}" \
                    && instance_recoverable "${dir}" "${iname}"; then
                    printf '%s\trecovered\n' "${iname}"
                fi
            fi
        elif [ -f "${dir}/.rmd-node-keep-data" ]; then
            iname="$(manifest_get "${dir}/.rmd-node-keep-data" name)"
            if valid_name "${iname}" \
                && [ "${dir}" = "${ROOT}/opt/rmd-node-${iname}" ]; then
                printf '%s\tkeep-data\n' "${iname}"
            fi
        else
            # Round 14: manifest deleted/corrupt but
            # node.json + credential healthy.
            iname="$(basename "${dir}")"
            iname="${iname#rmd-node-}"
            if valid_name "${iname}" \
                && instance_recoverable "${dir}" "${iname}"; then
                printf '%s\trecovered\n' "${iname}"
            fi
        fi
    done
}

reinstall_not_found() { # reinstall_not_found [name]
    if [ -n "${1:-}" ]; then
        die "نود نصب‌شده‌ای با نام «$1» روی این سرور پیدا نشد و چیزی تغییر نکرد. نصب مجدد فقط برای نودی است که قبلاً روی همین سرور نصب شده باشد؛ اول نصب اولیه را با کد اتصال پنل خودتان انجام دهید:
  ${REINSTALL_INSTALL_COMMAND}"
    fi
    die "هیچ نود نصب‌شده‌ای روی این سرور پیدا نشد و چیزی تغییر نکرد. نصب مجدد فقط برای نودی است که قبلاً روی همین سرور نصب شده باشد؛ اول نصب اولیه را با کد اتصال پنل خودتان انجام دهید:
  ${REINSTALL_INSTALL_COMMAND}"
}

# هویت قبل از نصب مجدد ثبت می‌شود تا بعد از restart با وضعیت روی دیسک
# مقایسه شود: instance_id و برای هر اتصال اسم و پنل خودش و اینکه
# credential داشته یا کد ذخیره‌شدهٔ در حال اتصال.
reinstall_capture_identity() {
    local manifest_src="${INST_MANIFEST}" i joined code_stored
    [ "${KEPT_DATA}" = "1" ] && manifest_src="${INST_KEEP_DATA_FILE}"
    REINSTALL_EXPECTED_INSTANCE_ID="$(manifest_get "${manifest_src}" instance_id)"
    if [ -z "${REINSTALL_EXPECTED_INSTANCE_ID}" ] && [ -f "${INST_CONFIG}" ]; then
        REINSTALL_EXPECTED_INSTANCE_ID="$(sed -n 's/.*"instance_id"[[:space:]]*:[[:space:]]*"\([A-Za-z0-9._-]*\)".*/\1/p' "${INST_CONFIG}" | head -n 1)"
    fi
    REINSTALL_EXPECTED_PANELS=""
    for i in "${!PANEL_NAMES[@]}"; do
        joined=0; code_stored=0
        panel_joined "${PANEL_NAMES[$i]}" && joined=1
        panel_join_code_stored "${PANEL_NAMES[$i]}" && code_stored=1
        REINSTALL_EXPECTED_PANELS="${REINSTALL_EXPECTED_PANELS}${PANEL_NAMES[$i]}	${PANEL_URLS[$i]}	${joined}	${code_stored}
"
    done
}

# بعد از نصب مجدد، هویت روی دیسک باید دقیقاً همان قبلی باشد: همان
# instance_id، همان اتصال‌ها با همان پنل‌ها، credential هر اتصال
# وصل‌شده سر جایش، و هیچ اتصال تازه‌ای ساخته نشده باشد. تنها تغییر
# مجاز این است که اتصالی که کد ذخیره‌شدهٔ خودش را داشت، همان join قبلی
# را کامل کرده باشد.
reinstall_identity_preserved() {
    load_panels
    local expected_count=0 pname purl joined code_stored now_joined now_code
    while IFS="$(printf '\t')" read -r pname purl joined code_stored; do
        [ -n "${pname}" ] || continue
        expected_count=$((expected_count + 1))
        panel_index "${pname}" >/dev/null || return 1
        [ "$(panel_url_of "${pname}")" = "${purl}" ] || return 1
        now_joined=0; now_code=0
        panel_joined "${pname}" && now_joined=1
        panel_join_code_stored "${pname}" && now_code=1
        if [ "${joined}" = "1" ]; then
            [ "${now_joined}" = "1" ] || return 1
        elif [ "${code_stored}" = "1" ]; then
            [ "${now_joined}" = "1" ] || [ "${now_code}" = "1" ] || return 1
        else
            [ "${now_joined}" = "0" ] && [ "${now_code}" = "0" ] || return 1
        fi
    done <<EOF_REINSTALL_EXPECTED
${REINSTALL_EXPECTED_PANELS}
EOF_REINSTALL_EXPECTED
    [ "${#PANEL_NAMES[@]}" -eq "${expected_count}" ] || return 1
    if [ -n "${REINSTALL_EXPECTED_INSTANCE_ID}" ]; then
        local now_id=""
        if [ -f "${INST_CONFIG}" ]; then
            now_id="$(sed -n 's/.*"instance_id"[[:space:]]*:[[:space:]]*"\([A-Za-z0-9._-]*\)".*/\1/p' "${INST_CONFIG}" | head -n 1)"
        fi
        [ "${now_id}" = "${REINSTALL_EXPECTED_INSTANCE_ID}" ] || return 1
    fi
    return 0
}

# Round 14: node.json deleted but gateway credentials remain.
# Rebuild panels[] from the credential dirs: each credential
# now carries its panel_url (round 14; older files may not).
# Fallback: the newest backup node.json whose panels cover
# every credential connection. Only panel_url/instance_id
# are read from credential files -- never printed, never the
# credential value. RECOVER_CONN_NAMES lists what was found
# for the precise failure message.
RECOVER_CONN_NAMES=""
RECOVER_NAMES_ARR=()
RECOVER_URLS_ARR=()
# recover_scan_credentials: read-only scan of surviving
# credentials (names + their panel_url when recorded).
# Shared by the real rebuild and the dry-run probe so the
# probe's verdict is exactly the real run's (round 15).
recover_scan_credentials() {
    RECOVER_NAMES_ARR=(); RECOVER_URLS_ARR=()
    local cred dir_name url
    for cred in "${INST_DIR}"/data/panels/*/node-credential.json \
                "${INST_DIR}"/data/panels/*/credential.json; do
        [ -f "${cred}" ] && [ ! -L "${cred}" ] || continue
        dir_name="$(basename "$(dirname "${cred}")")"
        valid_name "${dir_name}" || continue
        case " ${RECOVER_NAMES_ARR[*]:-} " in *" ${dir_name} "*) continue ;; esac
        RECOVER_NAMES_ARR+=("${dir_name}")
        url="$(config_string_field "${cred}" panel_url)"
        RECOVER_URLS_ARR+=("${url}")
    done
    if [ "${#RECOVER_NAMES_ARR[@]}" -eq 0 ] \
        && { [ -f "${INST_CREDENTIAL_FILE}" ] \
             || [ -f "${INST_DIR}/data/credential.json" ]; }; then
        local inst_cred="${INST_CREDENTIAL_FILE}"
        [ -f "${inst_cred}" ] || inst_cred="${INST_DIR}/data/credential.json"
        RECOVER_NAMES_ARR+=("${INST_NAME}")
        RECOVER_URLS_ARR+=("$(config_string_field "${inst_cred}" panel_url)")
    fi
    RECOVER_CONN_NAMES="${RECOVER_NAMES_ARR[*]:-}"
    [ "${#RECOVER_NAMES_ARR[@]}" -gt 0 ]
}

# recover_missing_node_config_probe: dry-run verdict, writes
# nothing. True iff recover_missing_node_config would rebuild
# node.json (all credential panel_urls present, or a backup
# node.json covering every credential connection).
recover_missing_node_config_probe() {
    [ -f "${INST_CONFIG}" ] && return 0
    recover_scan_credentials || return 1
    local i all_urls=1
    for i in "${!RECOVER_NAMES_ARR[@]}"; do
        case "${RECOVER_URLS_ARR[$i]}" in
            https://*) : ;;
            *) all_urls=0 ;;
        esac
    done
    if [ "${all_urls}" = "1" ]; then
        return 0
    fi
    local backup_cfg covers
    # shellcheck disable=SC2012
    for backup_cfg in $(ls -1dt "${INST_DIR}/backups"/*/node.json 2>/dev/null); do
        [ -f "${backup_cfg}" ] && [ ! -L "${backup_cfg}" ] || continue
        covers=1
        for i in "${!RECOVER_NAMES_ARR[@]}"; do
            grep -q "\"name\"[[:space:]]*:[[:space:]]*\"${RECOVER_NAMES_ARR[$i]}\"" \
                "${backup_cfg}" 2>/dev/null || covers=0
        done
        [ "${covers}" = "1" ] || continue
        grep -q '"panel_url"' "${backup_cfg}" 2>/dev/null || continue
        return 0
    done
    return 1
}

# load_recovered_panels_in_memory: dry-run only; panels[] from
# the credential scan, no file written.
load_recovered_panels_in_memory() {
    reset_panels
    local i
    for i in "${!RECOVER_NAMES_ARR[@]}"; do
        add_panel_entry "${RECOVER_NAMES_ARR[$i]}" "${RECOVER_URLS_ARR[$i]}"
    done
}

recover_missing_node_config() {
    [ -f "${INST_CONFIG}" ] && return 0
    recover_scan_credentials || return 1
    local -a names=("${RECOVER_NAMES_ARR[@]}") urls=("${RECOVER_URLS_ARR[@]}")
    local i all_urls=1
    for i in "${!names[@]}"; do
        case "${urls[$i]}" in
            https://*) : ;;
            *) all_urls=0 ;;
        esac
    done
    if [ "${all_urls}" = "1" ]; then
        local manifest_src="${INST_MANIFEST}"
        [ -f "${manifest_src}" ] || manifest_src="${INST_KEEP_DATA_FILE}"
        local bind_ip public_ip domain instance_id mode="standalone"
        bind_ip="$(manifest_get "${manifest_src}" ip)"
        [ -n "${bind_ip}" ] || bind_ip="$(config_string_field "${INST_STATUS_FILE}" bind_ip)"
        public_ip="$(manifest_get "${manifest_src}" public_ip)"
        [ -n "${public_ip}" ] || public_ip="${bind_ip}"
        domain="$(manifest_get "${manifest_src}" domain)"
        instance_id="$(manifest_get "${manifest_src}" instance_id)"
        [ "${#names[@]}" -gt 1 ] && mode="gateway"
        valid_ipv4 "${bind_ip}" || return 1
        local tmp panels_json=""
        for i in "${!names[@]}"; do
            [ -n "${panels_json}" ] && panels_json="${panels_json},"
            panels_json="${panels_json}
    {\"name\": \"$(json_escape "${names[$i]}")\", \"panel_url\": \"$(json_escape "$(normalize_panel_url "${urls[$i]}")")\", \"data_dir\": \"$(panel_canonical_data_dir "${names[$i]}")\", \"join_code_file\": \"$(panel_canonical_data_dir "${names[$i]}")/join-code\"}"
        done
        tmp="$(mktemp "${INST_DIR}/.node.json.XXXXXX")" || return 1
        cat > "${tmp}" <<EOF_RECOVER_CFG
{
  "instance_id": "$(json_escape "${instance_id}")",
  "mode": "${mode}",
  "name": "$(json_escape "${INST_NAME}")",
  "panels": [${panels_json}
  ],
  "bind_ip": "$(json_escape "${bind_ip}")",
  "public_ip": "$(json_escape "${public_ip}")"$([ -n "${domain}" ] && printf ',\n  "domain": "%s"' "$(json_escape "${domain}")"),
  "data_dir": "${INST_DIR_REAL}/data"
}
EOF_RECOVER_CFG
        chmod 0600 "${tmp}"
        chown "${INST_USER}:${INST_USER}" "${tmp}" 2>/dev/null || true
        fsync_path "${tmp}"
        mv -f "${tmp}" "${INST_CONFIG}" || { rm -f "${tmp}"; return 1; }
        fsync_path "${INST_DIR}"
        warn "node.json نمونهٔ «${INST_NAME}» پیدا نشد؛ اتصال‌ها (${RECOVER_CONN_NAMES}) از credentialهای خودشان بازسازی شدند و هویت و زمان باقی‌مانده دست نخورد."
        return 0
    fi
    # Older credentials without panel_url: newest backup
    # node.json covering every credential connection.
    local backup_cfg
    # shellcheck disable=SC2012
    for backup_cfg in $(ls -1dt "${INST_DIR}/backups"/*/node.json 2>/dev/null); do
        [ -f "${backup_cfg}" ] && [ ! -L "${backup_cfg}" ] || continue
        local covers=1
        for i in "${!names[@]}"; do
            grep -q "\"name\"[[:space:]]*:[[:space:]]*\"${names[$i]}\"" \
                "${backup_cfg}" 2>/dev/null || covers=0
        done
        [ "${covers}" = "1" ] || continue
        grep -q '"panel_url"' "${backup_cfg}" 2>/dev/null || continue
        local tmp2
        tmp2="$(mktemp "${INST_DIR}/.node.json.XXXXXX")" || return 1
        if cp -f "${backup_cfg}" "${tmp2}" && cmp -s "${backup_cfg}" "${tmp2}"; then
            chmod 0600 "${tmp2}"
            chown "${INST_USER}:${INST_USER}" "${tmp2}" 2>/dev/null || true
            fsync_path "${tmp2}"
            mv -f "${tmp2}" "${INST_CONFIG}" || { rm -f "${tmp2}"; return 1; }
            fsync_path "${INST_DIR}"
            warn "node.json نمونهٔ «${INST_NAME}» پیدا نشد؛ از بکاپ ${backup_cfg#${ROOT}} برگردانده شد تا اتصال‌ها (${RECOVER_CONN_NAMES}) با همان credential خودشان ادامه دهند."
            return 0
        fi
        rm -f "${tmp2}"
    done
    return 1
}

# ambiguous_name_gateways <name>: gateways OTHER than the
# instance of the same name that contain a connection called
# <name> (round 15). A bare --name matching both an instance
# and a connection elsewhere used to silently pick the
# instance -- for uninstall that deletes the whole instance
# when the operator meant one connection. Sets
# AMBIG_GATEWAYS (space-separated, may be empty).
AMBIG_GATEWAYS=""
ambiguous_name_gateways() {
    AMBIG_GATEWAYS=""
    find_panel_connection "$1" || return 0
    local g
    for g in ${CONN_GATEWAYS}; do
        [ "${g}" = "$1" ] || AMBIG_GATEWAYS="${AMBIG_GATEWAYS} ${g}"
    done
    AMBIG_GATEWAYS="${AMBIG_GATEWAYS# }"
}

cmd_reinstall() {
    require_root
    prompt_reinstall_token_mode
    # نصب مجدد تنظیمات نمونه را عوض نمی‌کند؛ گزینه‌ای که هویت/IP/حالت/
    # سقف‌ها را تغییر می‌دهد اینجا رد می‌شود تا خریدار با دستور آماده
    # چیزی را ناخواسته عوض نکند. --disable-extra-ports استثناست: اگر
    # فقط پورت اضافه اشغال شده باشد، راه روشن ادامه با 53/80/443 است.
    if [ "${MODE_GIVEN}" = "1" ] || [ -n "${BIND_IP}" ] \
        || [ -n "${PUBLIC_IP}" ] || [ "${DOMAIN_GIVEN}" = "1" ] \
        || [ "${NO_DOMAIN}" = "1" ] || [ "${MEMORY_GIVEN}" = "1" ] \
        || [ "${CPU_GIVEN}" = "1" ] || [ -n "${WEB_PORT}" ] \
        || [ "${KEEP_DATA}" = "1" ] || [ "${PURGE}" = "1" ]; then
        die "نصب مجدد تنظیمات نود (IP، حالت، دامنه و سقف منابع) را تغییر نمی‌دهد و چیزی تغییر نکرد. فقط بزنید: sudo bash install-rmd-node.sh reinstall — برای تغییر تنظیمات از install با همان نام استفاده کنید."
    fi
    # کد یا آدرس پنل تازه در نصب مجدد هرگز استفاده نمی‌شود؛ اگر در محیط
    # یا دستور آمده باشد نادیده گرفته می‌شود تا join تازه‌ای ساخته نشود.
    if [ -n "${JOIN_CODE}" ] || [ -n "${JOIN_CODE_FILE}" ] \
        || [ "${PANEL_URL_GIVEN}" = "1" ]; then
        warn "در نصب مجدد کد اتصال یا آدرس پنل تازه استفاده نمی‌شود؛ اتصال‌های ثبت‌شدهٔ خود نود حفظ می‌شوند و ثبت تازه‌ای ساخته نمی‌شود."
    fi
    JOIN_CODE=""; JOIN_CODE_FILE=""; PANEL_URL=""; PANEL_URL_GIVEN=0

    local -a candidates=()
    local cname ckind
    while IFS="$(printf '\t')" read -r cname ckind; do
        [ -n "${cname}" ] || continue
        candidates+=("${cname}")
    done <<EOF_REINSTALL_CANDIDATES
$(scan_reinstall_candidates)
EOF_REINSTALL_CANDIDATES

    local target=""
    if [ "${INSTANCE_EXPLICIT}" = "1" ] && [ -n "${GATEWAY}" ]; then
        die "--instance و --gateway با هم نمی‌شوند؛ چیزی تغییر نکرد. برای کل نمونه: reinstall --instance --name <نام-نمونه> — برای اتصال روی gateway: reinstall --gateway <نام-gateway> --name <نام-نود>"
    fi
    if [ -n "${GATEWAY}" ]; then
        valid_name "${GATEWAY}" || die "نام gateway معتبر نیست."
        target="${GATEWAY}"
    elif [ -n "${NAME}" ]; then
        valid_name "${NAME}" || die "نام نود معتبر نیست."
        local c
        for c in "${candidates[@]}"; do
            [ "${c}" = "${NAME}" ] && target="${NAME}"
        done
        if [ -n "${target}" ] && [ "${INSTANCE_EXPLICIT}" != "1" ]; then
            ambiguous_name_gateways "${NAME}"
            if [ -n "${AMBIG_GATEWAYS}" ]; then
                local amb_cmds="" g
                for g in ${AMBIG_GATEWAYS}; do
                    amb_cmds="${amb_cmds}
  sudo bash install-rmd-node.sh reinstall --gateway ${g} --name ${NAME}"
                done
                die "نام «${NAME}» مبهم است: هم نمونه‌ای با این اسم هست، هم اتصالی با همین اسم روی gateway دیگری (${AMBIG_GATEWAYS})؛ چیزی تغییر نکرد و نمونه‌ای انتخاب نشد. برای نصب مجدد کل نمونهٔ «${NAME}»: sudo bash install-rmd-node.sh reinstall --instance --name ${NAME} — برای نصب مجدد gatewayای که اتصال «${NAME}» رویش است:${amb_cmds}"
            fi
            instance_paths "${target}"
        fi
        if [ -z "${target}" ]; then
            if [ "${INSTANCE_EXPLICIT}" = "1" ]; then
                reinstall_not_found "${NAME}"
            fi
            # اسم یک اتصال داخل gateway: کل نمونهٔ درگاه نصب مجدد
            # می‌شود و همهٔ اتصال‌هایش حفظ می‌شوند.
            if find_panel_connection "${NAME}"; then
                if [ "${CONN_COUNT}" -gt 1 ]; then
                    die "نود «${NAME}» روی چند gateway هست و چیزی تغییر نکرد؛ gateway را مشخص کنید: sudo bash install-rmd-node.sh reinstall --gateway <نام-gateway> --name ${NAME}"
                fi
                target="${CONN_GATEWAY}"
                info "نود «${NAME}» روی gateway «${target}» است؛ کل نمونهٔ درگاه نصب مجدد می‌شود و همهٔ اتصال‌هایش با پنل و کلید خودشان حفظ می‌شوند."
            else
                reinstall_not_found "${NAME}"
            fi
        fi
    elif [ "${#candidates[@]}" -eq 0 ]; then
        reinstall_not_found
    elif [ "${#candidates[@]}" -eq 1 ]; then
        target="${candidates[0]}"
    else
        # چند نمونه بدون --name: اجرای غیرتعاملی (ربات فروشنده
        # با --yes، یا بدون ترمینال) هرگز لیست انتخابی و انتظار
        # ورودی ندارد؛ خطای روشن با کد خروج غیرصفر و دستور دقیق
        # هر نمونه داده می‌شود تا ربات همان نود خریدار را هدف
        # بگیرد. انتخاب شماره‌ای فقط برای انسان در ترمینال است.
        if [ "${ASSUME_YES}" = "1" ] \
            || ! { [ -t 0 ] || (exec 3<>/dev/tty) 2>/dev/null; }; then
            local list_cmds="" c token_flag=""
            [ "${NEW_TOKEN}" = "1" ] && token_flag=" --new-token"
            for c in "${candidates[@]}"; do
                list_cmds="${list_cmds}
  curl -fsSL https://github.com/RMDxRambod/RMD-Panel/releases/latest/download/install-rmd-node.sh | sudo bash -s -- reinstall --name ${c} --yes${token_flag}"
            done
            die "روی این سرور چند نمونهٔ نود هست و اسم نمونه داده نشده است؛ در اجرای غیرتعاملی نمونه‌ای انتخاب نشد و چیزی تغییر نکرد. دستور دقیق پشت دکمه برای هر نود:${list_cmds}"
        fi
        info "روی این سرور چند نمونهٔ نود نصب شده است:"
        local i
        for i in "${!candidates[@]}"; do
            info "  $((i + 1)). ${candidates[$i]}"
        done
        ask "شمارهٔ نمونه‌ای که باید نصب مجدد شود را وارد کنید: " 0
        local choice
        choice="$(printf '%s' "${ASK_VALUE}" \
            | normalize_digits | tr -d '[:space:]')"
        ASK_VALUE=""
        case "${choice}" in
            ''|*[!0-9]*)
                local list_cmds="" c
                for c in "${candidates[@]}"; do
                    list_cmds="${list_cmds}
  sudo bash install-rmd-node.sh reinstall --name ${c}"
                done
                die "نمونه‌ای انتخاب نشد و چیزی تغییر نکرد. نصب مجدد هر نمونه با دستور خودش انجام می‌شود:${list_cmds}"
                ;;
        esac
        choice=$((10#${choice}))
        if [ "${choice}" -lt 1 ] || [ "${choice}" -gt "${#candidates[@]}" ]; then
            die "شمارهٔ انتخاب‌شده معتبر نیست و چیزی تغییر نکرد. دوباره اجرا کنید و شمارهٔ نمونه را از لیست انتخاب کنید، یا اسم نمونه را بدهید: sudo bash install-rmd-node.sh reinstall --name <نام-نمونه>"
        fi
        target="${candidates[$((choice - 1))]}"
    fi

    # هدف باید واقعاً نمونهٔ نصب‌شده (یا keep-data) باشد.
    local found=0 c
    for c in "${candidates[@]}"; do
        [ "${c}" = "${target}" ] && found=1
    done
    [ "${found}" = "1" ] || reinstall_not_found "${target}"
    if [ -n "${GATEWAY}" ] && [ -n "${NAME}" ] && [ "${NAME}" != "${GATEWAY}" ]; then
        valid_name "${NAME}" || die "نام نود معتبر نیست."
        instance_paths "${target}"
        VALIDATE_CONFIG=1
        load_panels
        panel_index "${NAME}" >/dev/null \
            || die "نود «${NAME}» روی gateway «${target}» پیدا نشد و چیزی تغییر نکرد. اتصال‌های این gateway: ${PANEL_NAMES[*]:-ندارد}"
    fi

    NAME="${target}"
    GATEWAY=""
    instance_paths "${NAME}"
    check_foreign_collision
    [ "${EXISTING}" = "1" ] || reinstall_not_found "${NAME}"
    # Lock BEFORE reading/recovering config (round 15): the
    # recovery rebuild used to run unlocked, and in --dry-run
    # it wrote node.json to disk before the dry-run check.
    acquire_installer_lock
    if [ ! -f "${INST_CONFIG}" ] && [ "${DRY_RUN}" != "1" ]; then
        recover_missing_node_config || true
    fi
    VALIDATE_CONFIG=1
    load_panels
    if [ ! -f "${INST_CONFIG}" ] && [ "${DRY_RUN}" = "1" ]; then
        # Read-only recoverability probe: would the real run
        # rebuild node.json from the surviving credentials?
        if recover_missing_node_config_probe; then
            info "dry-run: node.json نمونهٔ «${NAME}» نیست ولی credential اتصال‌ها (${RECOVER_CONN_NAMES}) سالم است و در نصب مجدد واقعی کانفیگ از همان‌ها بازسازی می‌شود؛ در dry-run هیچ فایلی نوشته نشد."
            # Populate panels in memory only so identity/preflight
            # below see the real connections.
            load_recovered_panels_in_memory
        else
            if [ -n "${RECOVER_CONN_NAMES:-}" ]; then
                die "dry-run: کانفیگ نود «${NAME}» (${INST_DIR_REAL}/node.json) پیدا نشد و اتصال‌ها (${RECOVER_CONN_NAMES}) خودکار قابل بازسازی نیستند (آدرس پنل در credential قدیمی یا بکاپ‌ها نیست)؛ هیچ فایلی تغییر نکرد. راه خروج در نصب واقعی همان برگرداندن node.json از بکاپ است؛ کد تازه نزنید."
            fi
            die "dry-run: کانفیگ نود «${NAME}» (${INST_DIR_REAL}/node.json) پیدا نشد و credential سالمی هم برای بازسازی اتصال نیست؛ هیچ فایلی تغییر نکرد."
        fi
    fi
    if [ ! -f "${INST_CONFIG}" ] && [ "${DRY_RUN}" != "1" ]; then
        if [ -n "${RECOVER_CONN_NAMES:-}" ]; then
            die "کانفیگ نود «${NAME}» (${INST_DIR_REAL}/node.json) پیدا نشد ولی credential اتصال‌ها سالم مانده است: ${RECOVER_CONN_NAMES}. آدرس پنل این اتصال‌ها نه در credential قدیمی هست نه در بکاپ‌های ${INST_DIR_REAL}/backups، پس اتصال‌ها خودکار بازسازی نشدند و چیزی تغییر نکرد و credentialها دست نخوردند. راه خروج: node.json را از بکاپ برگردانید، یا آدرس پنل هر اتصال را از فروشنده بگیرید و node.json را با همان panels[] بسازید و دوباره بزنید: sudo bash install-rmd-node.sh reinstall --name ${NAME} — کد تازه نزنید؛ ثبت تازه زمان باقی‌مانده را از نو شروع می‌کند."
        fi
        die "کانفیگ نود «${NAME}» (${INST_DIR_REAL}/node.json) پیدا نشد و credential سالمی هم برای بازسازی اتصال نیست؛ چیزی تغییر نکرد. اگر دادهٔ نود پاک شده است، نصب اولیه با کد تازه لازم است:
  ${REINSTALL_INSTALL_COMMAND}"
    fi
    if [ "${#PANEL_NAMES[@]}" -eq 0 ] && [ -f "${INST_CREDENTIAL_FILE}" ]; then
        die "در کانفیگ نود «${NAME}» اتصال ثبت‌شده‌ای نیست ولی credential آن مانده است؛ هویت این نود با نصب مجدد قابل حفظ نیست و چیزی تغییر نکرد. وضعیت را با پشتیبانی بررسی کنید و فایل‌های نمونه را دستی پاک نکنید."
    fi
    reinstall_capture_identity
    REINSTALL=1
    if [ "${NEW_TOKEN}" = "1" ] && [ -n "${NEW_TOKEN_PANEL}" ]; then
        # صدور محدود به یک اتصال (نصب مجدد از داخل پنل همان مشتری):
        # همان اتصال باید باشد و وصل شده باشد؛ اتصال‌های دیگر
        # نه بررسی می‌شوند نه توکنشان عوض می‌شود.
        if ! panel_index "${NEW_TOKEN_PANEL}" >/dev/null; then
            die "اتصال «${NEW_TOKEN_PANEL}» روی این نمونه پیدا نشد و چیزی تغییر نکرد؛ توکن جدید فقط برای اتصال موجود همان نمونه صادر می‌شود."
        fi
        if ! panel_joined "${NEW_TOKEN_PANEL}"; then
            die "توکن جدید فقط برای نودی صادر می‌شود که به پنل خودش وصل و در آن تأیید شده باشد؛ اتصال «${NEW_TOKEN_PANEL}» هنوز وصل نشده است و چیزی تغییر نکرد."
        fi
    fi
    if [ "${NEW_TOKEN}" = "1" ] && [ -z "${NEW_TOKEN_PANEL}" ]; then
        # توکن جدید فقط برای اتصال تأییدشده صادر می‌شود؛ اگر هیچ
        # اتصالی credential ندارد، قبل از هر تغییری متوقف می‌شویم تا
        # نصب مجدد بی‌دلیل انجام و برگردانده نشود.
        local _joined_any=0 _pi
        for _pi in "${!PANEL_NAMES[@]}"; do
            panel_joined "${PANEL_NAMES[$_pi]}" && _joined_any=1
        done
        if [ "${_joined_any}" != "1" ]; then
            die "توکن جدید فقط برای نودی صادر می‌شود که به پنل خودش وصل و در آن تأیید شده باشد؛ این نمونه هنوز اتصال تأییدشده‌ای ندارد و چیزی تغییر نکرد. اول نود را با کد پنل خودش وصل و در پنل تأیید کنید، یا نصب مجدد با همان وضعیت فعلی را بدون --new-token بزنید: sudo bash install-rmd-node.sh reinstall --name ${NAME} --yes"
        fi
    fi
    info "نصب مجدد نمونهٔ «${NAME}»: باینری و سرویس و فایل‌ها از نو و سالم نصب می‌شوند؛ هویت نود و اتصال به همان پنل(ها) و کاربران و مصرف و زمان باقی‌مانده حفظ می‌شود."
    if [ "${NEW_TOKEN}" = "1" ] && [ -n "${NEW_TOKEN_PANEL}" ]; then
        info "حالت توکن جدید: فقط برای اتصال «${NEW_TOKEN_PANEL}» از پنل خودش توکن تازه صادر و توکن قبلی همان اتصال باطل می‌شود؛ توکن اتصال‌های دیگر دست نمی‌خورد و کد اتصال و تأیید دوباره لازم نیست. اگر صدور توکن جدید شکست بخورد، توکن قبلی و نود قبلی کامل برمی‌گردند."
    elif [ "${NEW_TOKEN}" = "1" ]; then
        info "حالت توکن جدید: برای هر اتصال تأییدشدهٔ نمونه از پنل خودش توکن تازه صادر و توکن قبلی باطل می‌شود؛ کد اتصال و تأیید دوباره لازم نیست و دورهٔ تازه‌ای شروع نمی‌شود. اگر صدور توکن جدید شکست بخورد، توکن قبلی و نود قبلی کامل برمی‌گردند."
    else
        info "حالت پیش‌فرض: همان توکن قبلی نگه داشته می‌شود؛ کد اتصال تازه لازم نیست، ثبت یا تأیید تازه‌ای در پنل ساخته نمی‌شود و دورهٔ تازه‌ای شروع نمی‌شود."
    fi
    if [ "${#PANEL_NAMES[@]}" -eq 0 ]; then
        warn "این نمونه هنوز به هیچ پنلی وصل نشده است؛ نصب مجدد فایل‌ها را تازه می‌کند ولی اتصال یا کد تازه نمی‌سازد."
    fi
    cmd_install
}

# ------------------------------------------------------------------------------
# join: اتصال outbound با کد یک‌بارمصرف کوتاه‌عمر همان مشتری. کد فقط در
# join_code_file همان اتصال (0600) می‌نشیند، بعد از join موفق پاک می‌شود
# و هیچ‌جا چاپ نمی‌شود.
# ------------------------------------------------------------------------------
# آدرس پنل همان مشتری: اعتبارسنجی https و پرسش تعاملی. آدرس از کانفیگ
# نمونه یا پنل مشتری قبلی برداشته نمی‌شود تا نود دوم به پنل مشتری اول
# نرود؛ فقط اتصال موجودِ خودش پنل ثبت‌شده‌اش را دارد.
read_panel_url() { # read_panel_url <required:0/1>
    local required="${1:-1}"
    PANEL_URL="$(printf '%s' "${PANEL_URL}" | tr -d '[:space:]')"
    PANEL_URL="${PANEL_URL%/}"
    if [ -z "${PANEL_URL}" ]; then
        if [ "${required}" = "1" ]; then
            ask "آدرس پنل همین مشتری را وارد کنید (همان که در صفحهٔ کد اتصال پنل او نوشته شده، مثل https://panel-a.example.com): " 0
        else
            ask "آدرس پنل همین مشتری را وارد کنید (همان که در صفحهٔ کد اتصال پنل او نوشته شده، مثل https://panel-a.example.com؛ خالی یعنی فعلاً بدون اتصال): " 0
        fi
        PANEL_URL="$(printf '%s' "${ASK_VALUE}" | tr -d '[:space:]')"
        ASK_VALUE=""
        PANEL_URL="${PANEL_URL%/}"
    fi
    if [ -z "${PANEL_URL}" ]; then
        if [ "${required}" = "1" ]; then
            die "آدرس پنل همین مشتری داده نشد. آن را از صفحهٔ کد اتصال در پنل او بردارید و با --panel-url یا RMD_PANEL_URL بدهید. چیزی تغییر نکرد و کد مصرف نشد."
        fi
        return 0
    fi
    local normalized_url
    normalized_url="$(normalize_panel_url "${PANEL_URL}")"
    if [ "${normalized_url}" != "${PANEL_URL}" ]; then
        info "مسیر اضافهٔ آدرس پنل حذف شد؛ آدرس پنل همین مشتری: ${normalized_url}"
        PANEL_URL="${normalized_url}"
    fi
    case "${PANEL_URL}" in
        https://*[A-Za-z0-9]*) ;;
        *) die "آدرس پنل باید با https:// شروع شود (مثل https://panel-a.example.com). چیزی تغییر نکرد و کد مصرف نشد." ;;
    esac
    case "${PANEL_URL}" in
        *[!A-Za-z0-9.:/_-]*)
            die "قالب آدرس پنل درست نیست؛ آن را دقیقاً از صفحهٔ کد اتصال پنل همین مشتری کپی کنید. چیزی تغییر نکرد و کد مصرف نشد." ;;
    esac
    PANEL_URL_GIVEN=1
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
            ask "کد یک‌بارمصرف اتصال همین مشتری را وارد کنید (هنگام تایپ دیده نمی‌شود): " 1
        else
            ask "کد یک‌بارمصرف اتصال همین مشتری را وارد کنید (هنگام تایپ دیده نمی‌شود؛ خالی یعنی فعلاً بدون اتصال): " 1
        fi
        JOIN_CODE="$(printf '%s' "${ASK_VALUE}" | tr -d '[:space:]')"
        ASK_VALUE=""
    fi
    if [ -z "${JOIN_CODE}" ]; then
        if [ "${required}" = "1" ]; then
            die "کد یک‌بارمصرف همین مشتری داده نشد. کد را با پرسش مخفی، RMD_NODE_JOIN_CODE یا --join-code-file بدهید؛ در آرگومان خط فرمان ندهید. چیزی تغییر نکرد."
        fi
        return 0
    fi
    case "${JOIN_CODE}" in
        *[!A-Za-z0-9._-]*)
            die "قالب کد یک‌بارمصرف درست نیست؛ کد را دوباره از پنل همین مشتری بگیرید. چیزی تغییر نکرد." ;;
    esac
    [ "${#JOIN_CODE}" -ge 6 ] || die "کد یک‌بارمصرف خیلی کوتاه است؛ احتمالاً ناقص کپی شده است."
    [ "${#JOIN_CODE}" -le 256 ] || die "کد یک‌بارمصرف بیش از حد بلند است؛ احتمالاً اشتباه کپی شده است."
    # با کد اتصال، آدرس پنل همان مشتری هم اجباری است (مگر اتصال موجود
    # پنل ثبت‌شدهٔ خودش را داشته باشد).
    if [ "${JOIN_PANEL_KNOWN:-0}" != "1" ]; then
        read_panel_url 1
    fi
}

# ورودی اتصال تازه به ترتیب: آدرس پنل همان مشتری، بعد کد همان مشتری.
read_new_connection_inputs() { # read_new_connection_inputs <required:0/1>
    local required="${1:-1}"
    if [ "${required}" = "1" ]; then
        read_panel_url 1
        JOIN_PANEL_KNOWN=1
        read_join_code 1
        JOIN_PANEL_KNOWN=0
        return 0
    fi
    read_panel_url 0
    if [ -n "${PANEL_URL}" ]; then
        JOIN_PANEL_KNOWN=1
        read_join_code 0
        JOIN_PANEL_KNOWN=0
    else
        JOIN_PANEL_KNOWN=0
        read_join_code 0
    fi
}

cmd_join() {
    require_root
    valid_name "${NAME}" || die "نام نود معتبر نیست."
    if [ -n "${GATEWAY}" ]; then
        die "دستور قدیمی join با --gateway حذف شده است و چیزی ساخته نشد و کد مصرف نشد. نود تازه روی همان سرور با install اضافه می‌شود و اسم نود، آدرس پنل همان مشتری و کد همان مشتری را می‌پرسد: sudo bash install-rmd-node.sh install --gateway ${GATEWAY} --name ${NAME} — برای وصل‌کردن اتصال موجود با کد خودش: sudo bash install-rmd-node.sh join --name ${NAME}"
    fi
    instance_paths "${NAME}"
    if [ -f "${INST_MANIFEST}" ]; then
        add_or_join_connection "${NAME}" "${NAME}"
        return 0
    fi
    if find_panel_connection "${NAME}"; then
        if [ "${CONN_COUNT}" -gt 1 ]; then
            die "نود «${NAME}» روی چند gateway هست؛ اتصال موجود را با install و gateway مشخص وصل کنید: install --gateway <نام-gateway> --name ${NAME}. چیزی تغییر نکرد و کد مصرف نشد."
        fi
        add_or_join_connection "${CONN_GATEWAY}" "${NAME}"
        return 0
    fi
    if find_legacy_record "${NAME}"; then
        die "برای «${NAME}» فقط رکورد قدیمی بدون پنل و کد جدا هست و اتصال واقعی نیست؛ چیزی تغییر نکرد و کد مصرف نشد. آن را با نصب تازه و پنل و کد خودش بسازید: sudo bash install-rmd-node.sh install --gateway ${LEGACY_GATEWAY} --name ${NAME}"
    fi
    die "نودی با نام «${NAME}» پیدا نشد؛ نود تازه را با install بسازید تا اسم، آدرس پنل همان مشتری و کد همان مشتری پرسیده شود."
}

# ------------------------------------------------------------------------------
# status / usage / logs / list — فقط خواندن، با حذف credential از خروجی.
# ------------------------------------------------------------------------------
# حذف کدهای ذخیره‌شده و الگوهای credential از متن ورودی.
redact_stream() { # redact_stream <secret-file...>
    local secrets_file
    secrets_file="$(mktemp "${TMPDIR:-/tmp}/rmd-node-secrets.XXXXXX")"
    chmod 0600 "${secrets_file}"
    printf '__rmd_no_secret_placeholder__\n' > "${secrets_file}"
    local f
    for f in "$@"; do
        if [ -f "${f}" ]; then
            case "${f}" in
                */join-code) cat "${f}" >> "${secrets_file}" ;;
                *) sed -n 's/^\(WPDNS_NODE_JOIN_CODE\|RMD_NODE_JOIN_CODE\|RMD_NODE_JOIN_TOKEN\|[A-Z_]*ACTIVATION_KEY\)=//p' "${f}" >> "${secrets_file}" ;;
            esac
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
            gsub(/"(WPDNS_NODE_JOIN_CODE|RMD_NODE_JOIN_CODE|RMD_NODE_JOIN_TOKEN|[A-Z_]*ACTIVATION_KEY|join_code|node_credential|credential|api_key|admin_password)"[ ]*:[ ]*"[^"]*"/, "\"secret\":\"[حذف‌شده]\"", line)
            gsub(/(WPDNS_NODE_JOIN_CODE|RMD_NODE_JOIN_CODE|RMD_NODE_JOIN_TOKEN|[A-Z_]*ACTIVATION_KEY|join_code|node_credential|credential|api_key|admin_password|Authorization)[=: ]+[^ ]+/, "[حذف‌شده]", line)
            print line
        }' "${secrets_file}" -
    rm -f "${secrets_file}"
}

instance_secret_files() {
    printf '%s\n' "${INST_ENV_FILE}"
    local i d
    for i in "${!PANEL_NAMES[@]}"; do
        printf '%s\n' "$(panel_join_fs_file "${PANEL_NAMES[$i]}")"
    done
    for d in "${INST_DIR}"/nodes/*/node.env; do
        [ -f "${d}" ] && printf '%s\n' "${d}"
    done
    return 0
}

print_connection_status() { # print_connection_status <gateway> <node>
    instance_paths "$1"
    [ -f "${INST_MANIFEST}" ] || die "gateway با نام «$1» پیدا نشد."
    load_panels
    panel_index "$2" >/dev/null \
        || die "نود «$2» روی gateway «$1» پیدا نشد."
    load_manifest_fields
    local active state
    active="$(systemctl is-active "${INST_UNIT}" 2>/dev/null || true)"
    state="$(panel_state "$2")"
    info "نود: $2"
    info "  gateway: $1 (IP ${BIND_IP} — DNS 53 (UDP/TCP)، HTTP 80، HTTPS/SNI 443؛ درگاه فقط پورت‌های مشترک است)"
    info "  پنل خودش: $(panel_url_of "$2")"
    info "  دادهٔ خودش: $(panel_canonical_data_dir "$2") | پروسهٔ درگاه: ${active:-نامشخص}"
    case "${state}" in
        active)
            info "  وضعیت: تأیید شده در پنل خودش و سرویس کاربر نهایی این نود فعال است."
            ;;
        pending-approval)
            info "  وضعیت: وصل شده و منتظر تأیید مدیر در پنل خودش است (pending approval)؛ تا تأیید، سرویس کاربر نهایی این نود فعال نیست."
            ;;
        joining)
            info "  وضعیت: کد خودش ثبت شده و اتصال outbound به پنل خودش در حال انجام است؛ منتظر تأیید مدیر در پنل همان مشتری بمانید و تا تأیید سرویس کاربر نهایی این نود فعال نیست."
            ;;
        not-joined)
            info "  وضعیت: هنوز به پنل خودش وصل نشده است؛ با join و کد تازهٔ همان مشتری وصل کنید. تا تأیید مدیر سرویس کاربر نهایی این نود فعال نیست."
            ;;
        *)
            info "  وضعیت: ${state} — سرویس کاربر نهایی این نود فعال نیست؛ در پنل خودش بررسی کنید."
            ;;
    esac
}

print_legacy_status() { # print_legacy_status <gateway> <node>
    instance_paths "$1"
    info "نود: $2"
    info "  gateway: $1 (IP $(manifest_get "${INST_MANIFEST}" ip))"
    warn "برای این اسم فقط رکورد قدیمی بدون پنل و کد جدا هست؛ اتصال واقعی نیست و سرویس کاربر نهایی ندارد."
    info "  با نصب تازه و پنل و کد خودش بسازیدش: sudo bash install-rmd-node.sh install --gateway $1 --name $2"
}

cmd_status() {
    valid_name "${NAME}" || die "نام نود معتبر نیست."
    if [ -n "${GATEWAY}" ]; then
        valid_name "${GATEWAY}" || die "نام gateway معتبر نیست."
        instance_paths "${GATEWAY}"
        [ -f "${INST_MANIFEST}" ] || die "gateway با نام «${GATEWAY}» پیدا نشد."
        load_panels
        if panel_index "${NAME}" >/dev/null; then
            print_connection_status "${GATEWAY}" "${NAME}"
            return 0
        fi
        if legacy_record_exists "${NAME}"; then
            print_legacy_status "${GATEWAY}" "${NAME}"
            return 0
        fi
        die "نود «${NAME}» روی gateway «${GATEWAY}» پیدا نشد."
    fi
    instance_paths "${NAME}"
    if [ ! -f "${INST_MANIFEST}" ]; then
        if find_panel_connection "${NAME}"; then
            if [ "${CONN_COUNT}" -gt 1 ]; then
                die "نود «${NAME}» روی چند gateway هست؛ gateway را با --gateway مشخص کنید."
            fi
            print_connection_status "${CONN_GATEWAY}" "${NAME}"
            return 0
        fi
        if find_legacy_record "${NAME}"; then
            print_legacy_status "${LEGACY_GATEWAY}" "${NAME}"
            return 0
        fi
        die "نمونه‌ای با نام «${NAME}» پیدا نشد."
    fi
    load_panels
    local mode ip domain active enabled state node_state i d
    mode="$(manifest_get "${INST_MANIFEST}" mode)"
    if [ "${#PANEL_NAMES[@]}" -gt 1 ]; then mode="gateway"; fi
    ip="$(manifest_get "${INST_MANIFEST}" ip)"
    domain="$(manifest_get "${INST_MANIFEST}" domain)"
    # Round 13: manifest is daemon-writable; never print
    # raw control characters to the operator terminal.
    case "${mode}" in standalone|gateway) ;; *) mode="standalone" ;; esac
    valid_ipv4 "${ip}" || ip="(نامعتبر)"
    if [ -n "${domain}" ] && ! valid_domain "${domain}"; then
        domain="(نامعتبر)"
    fi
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
            info "  اتصال/تأیید: دست‌کم یک نود تأیید شده و سرویس کاربر نهایی فعال است${node_state:+ (state=${node_state})}."
            ;;
        pending-approval)
            info "  اتصال/تأیید: وصل شده و منتظر تأیید مدیر در پنل خودش است (pending approval)${node_state:+ (state=${node_state})}؛ تا تأیید، سرویس کاربر نهایی آن نود فعال نیست."
            ;;
        joining)
            info "  اتصال/تأیید: کد یک‌بارمصرف ثبت شده و اتصال outbound در حال انجام است؛ منتظر تأیید مدیر در پنل همان مشتری بمانید و تا تأیید سرویس کاربر نهایی آن نود فعال نیست."
            ;;
        not-joined)
            info "  اتصال/تأیید: هنوز وصل نشده است؛ با join و کد یک‌بارمصرف تازهٔ همان مشتری وصل کنید. تا تأیید مدیر سرویس کاربر نهایی فعال نیست."
            ;;
        *)
            info "  اتصال/تأیید: ${state}${node_state:+ (state=${node_state})} — جزئیات هر اتصال پایین آمده است."
            ;;
    esac
    if [ "${#PANEL_NAMES[@]}" -eq 0 ]; then
        info "  اتصال‌ها: (هیچ‌کدام؛ نود تازه با install و پنل و کد خودش اضافه می‌شود)"
    else
        info "  اتصال‌ها (هر مشتری پنل، کد و کلید جدا دارد؛ درگاه فقط پورت مشترک است):"
        for i in "${!PANEL_NAMES[@]}"; do
            info "  └ نود «${PANEL_NAMES[$i]}» | پنل خودش: ${PANEL_URLS[$i]} | وضعیت: $(panel_state "${PANEL_NAMES[$i]}")"
        done
    fi
    for d in "${INST_DIR}"/nodes/*; do
        if [ -f "${d}/.rmd-node-logical" ]; then
            warn "رکورد قدیمی «$(basename "${d}")» بدون پنل و کد جدا هست و اتصال واقعی نیست؛ با install و پنل و کد خودش بسازیدش."
        fi
    done
}

# usage: یک دستور مشخص، بدون نوشتن اسم نود در دستور. لیست شماره‌دار
# نودها می‌آید، شماره انتخاب می‌شود و فقط اسم نود، آنلاین/آفلاین و
# مصرف امروز/این ماه/کل همان نود نشان داده می‌شود. آی‌پی کاربر، نام
# کاربر و لینک اشتراک هیچ‌جا چاپ نمی‌شود.
persian_number() { # persian_number <n>
    printf '%s' "$1" | sed -e 's/0/۰/g' -e 's/1/۱/g' -e 's/2/۲/g' \
        -e 's/3/۳/g' -e 's/4/۴/g' -e 's/5/۵/g' -e 's/6/۶/g' \
        -e 's/7/۷/g' -e 's/8/۸/g' -e 's/9/۹/g'
}

format_usage_bytes() { # format_usage_bytes <bytes>
    awk -v n="$1" 'BEGIN {
        if (n < 1024) { printf "%d بایت", n; exit }
        split("کیلوبایت مگابایت گیگابایت ترابایت", units, " ")
        value = n
        for (i = 1; i <= 4; i++) {
            value /= 1024; unit = units[i]
            if (value < 1024) break
        }
        text = sprintf("%.2f", value)
        sub(/0+$/, "", text); sub(/\.$/, "", text)
        printf "%s %s", text, unit
    }'
}

# مصرف یک اتصال از status.json درگاه: tenantهای همان panel جمع می‌شوند
# (tenant_id دو مشتری می‌تواند یکی باشد؛ ملاک panel است). فقط اسم نود،
# آنلاین/آفلاین و مصرف امروز/ماه/کل چاپ می‌شود. اگر status این اتصال را
# نداشت، خطا برمی‌گردد تا گزارش باینری استفاده شود.
usage_from_status() { # usage_from_status <node-name>
    local node_name="$1"
    [ -f "${INST_STATUS_FILE}" ] || return 1
    local parsed
    parsed="$(json_split "${INST_STATUS_FILE}" | awk -v want="${node_name}" '
        function trim(x) { gsub(/^[ \t]+|[ \t]+$/, "", x); return x }
        {
            line = trim($0)
            if (line == "[") { if (section != "") depth++; next }
            if (line == "]") {
                if (section != "") { depth--; if (depth <= 0) section = "" }
                next
            }
            if (line == "{") {
                if (section == "tenants") {
                    panel = ""; online = 0; today = 0; month = 0; total = 0
                }
                next
            }
            if (line == "}") {
                if (section == "tenants" && panel == want) {
                    found = 1
                    if (online) any_online = 1
                    sum_today += today; sum_month += month; sum_total += total
                }
                next
            }
            if (!match(line, /^"[^"]+"[ \t]*:/)) next
            key = substr(line, 2, RLENGTH - 3)
            gsub(/[ \t]/, "", key)
            value = trim(substr(line, RLENGTH + 1))
            gsub(/^"|"$/, "", value)
            if (section == "" && key == "tenants") { section = "tenants"; depth = 0; next }
            if (section == "" && key == "panels") { section = "panels"; depth = 0; next }
            if (section == "tenants") {
                if (key == "panel") panel = value
                else if (key == "online") online = (value == "true")
                else if (key == "usage_today_bytes") today = value + 0
                else if (key == "usage_month_bytes") month = value + 0
                else if (key == "usage_total_bytes") total = value + 0
            } else if (section == "") {
                if (key == "serving") serving = (value == "true")
                else if (key == "updated_at") updated = value + 0
            }
        }
        END {
            printf "%d\t%d\t%.0f\t%.0f\t%.0f\t%d\t%.0f\n", found, any_online,
                sum_today, sum_month, sum_total, serving, updated
        }')"
    local found any_online today month total serving updated
    IFS="$(printf '\t')" read -r found any_online today month total serving updated <<EOF_USAGE_STATUS
${parsed}
EOF_USAGE_STATUS
    [ "${found}" = "1" ] || return 1
    local interval now fresh_for state_word="آفلاین"
    interval="$(sed -n 's/.*"heartbeat_interval_sec"[[:space:]]*:[[:space:]]*\([0-9]*\).*/\1/p' "${INST_CONFIG}" | head -n 1)"
    case "${interval}" in ""|*[!0-9]*|0) interval=30 ;; esac
    fresh_for=$((3 * interval + 30))
    now="$(date +%s)"
    if [ "${serving}" = "1" ] && [ "${any_online}" = "1" ] \
        && [ "${updated}" -gt 0 ] && [ $((now - updated)) -le "${fresh_for}" ]; then
        state_word="آنلاین"
    fi
    info "نام نود: ${node_name}"
    info "  وضعیت: ${state_word}"
    info "  مصرف امروز: $(format_usage_bytes "${today}")"
    info "  مصرف این ماه: $(format_usage_bytes "${month}")"
    info "  مصرف کل: $(format_usage_bytes "${total}")"
    return 0
}

cmd_usage() {
    if [ "${NAME_GIVEN}" = "1" ] || [ -n "${GATEWAY}" ]; then
        die "برای مصرف فقط همین دستور را بزنید: sudo bash install-rmd-node.sh usage — لیست شماره‌دار نودها می‌آید و شمارهٔ نود را انتخاب می‌کنید؛ اسم نود داخل دستور نوشته نمی‌شود."
    fi
    local -a usage_nodes=() usage_gateways=()
    local iname imode iip i
    while IFS="$(printf '\t')" read -r iname imode iip; do
        [ -n "${iname}" ] || continue
        instance_paths "${iname}"
        load_panels
        for i in "${!PANEL_NAMES[@]}"; do
            usage_nodes+=("${PANEL_NAMES[$i]}")
            usage_gateways+=("${iname}")
        done
    done <<EOF_USAGE_SCAN
$(scan_instances)
EOF_USAGE_SCAN
    if [ "${#usage_nodes[@]}" -eq 0 ]; then
        info "هیچ نودی روی این سرور ثبت نشده است."
        return 0
    fi
    info "نودها:"
    for i in "${!usage_nodes[@]}"; do
        info "$(persian_number $((i + 1))). ${usage_nodes[$i]}"
    done
    printf '%s' "یکی از نودها را انتخاب کن (شماره را وارد کن): "
    local choice=""
    if [ -t 0 ] && [ -r /dev/tty ]; then
        IFS= read -r choice </dev/tty || choice=""
    else
        IFS= read -r choice || choice=""
    fi
    choice="$(printf '%s' "${choice}" | normalize_digits | tr -d '[:space:]')"
    case "${choice}" in
        ""|*[!0-9]*)
            die "شمارهٔ نود معتبر نیست؛ دوباره usage را اجرا کن و شمارهٔ یکی از نودهای لیست را وارد کن." ;;
    esac
    if [ "${choice}" -lt 1 ] || [ "${choice}" -gt "${#usage_nodes[@]}" ]; then
        die "شمارهٔ ${choice} در لیست نیست؛ دوباره usage را اجرا کن و شمارهٔ یکی از نودهای لیست را وارد کن."
    fi
    local node_name="${usage_nodes[$((10#${choice} - 1))]}"
    local gateway_name="${usage_gateways[$((10#${choice} - 1))]}"
    instance_paths "${gateway_name}"
    [ -f "${INST_MANIFEST}" ] || die "gateway نود انتخاب‌شده پیدا نشد."
    load_panels
    if usage_from_status "${node_name}"; then
        return 0
    fi
    [ -x "${INST_DIR}/bin/rmd-node" ] || die "باینری نود پیدا نشد؛ اول update را اجرا کنید."
    local raw rc
    raw="$(run_instance_binary node usage -config "${INST_DIR}/node.json" -tenant "${node_name}" 2>&1)"
    rc=$?
    if [ "${rc}" -ne 0 ]; then
        printf '%s\n' "${raw}" | redact_stream $(instance_secret_files) \
            | sed -E 's/\b([0-9]{1,3}\.){3}[0-9]{1,3}\b/[حذف‌شده]/g' >&2
        die "گزارش مصرف نود «${node_name}» خوانده نشد."
    fi
    # فقط اسم، آنلاین/آفلاین و مصرف امروز/ماه/کل؛ بقیهٔ خروجی باینری و
    # هر آی‌پی‌ای حذف می‌شود.
    local filtered
    filtered="$(printf '%s\n' "${raw}" | grep -E 'نام نود|وضعیت|آنلاین|آفلاین|مصرف امروز|مصرف این ماه|مصرف ماه|مصرف کل|^[[:space:]]*(node|status|today|month|total)[[:space:]]*:' || true)"
    if [ -z "${filtered}" ]; then
        local active_word="آفلاین"
        if panel_joined "${node_name}" \
            && systemctl is-active --quiet "${INST_UNIT}" 2>/dev/null; then
            active_word="آنلاین"
        fi
        info "نام نود: ${node_name}"
        info "  وضعیت: ${active_word}"
        warn "مصرف این نود خوانده نشد."
        return 1
    fi
    case "${filtered}" in
        *"${node_name}"*) : ;;
        *) info "نام نود: ${node_name}" ;;
    esac
    printf '%s\n' "${filtered}" | redact_stream $(instance_secret_files) \
        | sed -E 's/\b([0-9]{1,3}\.){3}[0-9]{1,3}\b/[حذف‌شده]/g'
}

cmd_logs() {
    valid_name "${NAME}" || die "نام نود معتبر نیست."
    case "${LOG_LINES}" in ""|*[!0-9]*) die "تعداد خط لاگ باید عدد باشد." ;; esac
    if [ -n "${GATEWAY}" ]; then
        valid_name "${GATEWAY}" || die "نام gateway معتبر نیست."
        instance_paths "${GATEWAY}"
        [ -f "${INST_MANIFEST}" ] || die "gateway با نام «${GATEWAY}» پیدا نشد."
        load_panels
        if panel_index "${NAME}" >/dev/null; then
            info "نود «${NAME}» پنل و کد و کلید جدا دارد؛ لاگ پروسهٔ درگاه مشترک «${GATEWAY}» نشان داده می‌شود:"
        elif legacy_record_exists "${NAME}"; then
            warn "برای «${NAME}» فقط رکورد قدیمی بدون پنل و کد جدا هست؛ لاگ gateway «${GATEWAY}» نشان داده می‌شود:"
        else
            die "نود «${NAME}» روی gateway «${GATEWAY}» پیدا نشد."
        fi
    else
        instance_paths "${NAME}"
        if [ ! -f "${INST_MANIFEST}" ]; then
            if find_panel_connection "${NAME}"; then
                if [ "${CONN_COUNT}" -gt 1 ]; then
                    die "نود «${NAME}» روی چند gateway هست؛ gateway را با --gateway مشخص کنید."
                fi
                instance_paths "${CONN_GATEWAY}"
                load_panels
                info "نود «${NAME}» پنل و کد و کلید جدا دارد؛ لاگ پروسهٔ درگاه مشترک «${CONN_GATEWAY}» نشان داده می‌شود:"
            else
                die "نمونه‌ای با نام «${NAME}» پیدا نشد."
            fi
        else
            load_panels
        fi
    fi
    local secret_list
    secret_list="$(instance_secret_files)"
    # shellcheck disable=SC2086
    journalctl -u "${INST_UNIT}" -n "${LOG_LINES}" --no-pager 2>/dev/null \
        | redact_stream ${secret_list}
}

cmd_list() {
    local found=0 iname imode iip i d active state
    while IFS="$(printf '\t')" read -r iname imode iip; do
        [ -n "${iname}" ] || continue
        found=1
        active="$(systemctl is-active "rmd-node-${iname}.service" 2>/dev/null || true)"
        instance_paths "${iname}"
        load_panels
        if [ "${#PANEL_NAMES[@]}" -gt 1 ]; then imode="gateway"; fi
        state="$(derive_join_state)"
        info "${iname} | حالت: ${imode} | IP: ${iip} | سرویس: ${active:-نامشخص} | اتصال/تأیید: ${state}"
        for i in "${!PANEL_NAMES[@]}"; do
            info "  └ نود «${PANEL_NAMES[$i]}» | پنل خودش: ${PANEL_URLS[$i]} | وضعیت: $(panel_state "${PANEL_NAMES[$i]}")"
        done
        for d in "${INST_DIR}"/nodes/*; do
            if [ -f "${d}/.rmd-node-logical" ]; then
                warn "رکورد قدیمی «$(basename "${d}")» بدون پنل و کد جدا هست و اتصال واقعی نیست."
            fi
        done
    done <<EOF_LIST
$(scan_instances)
EOF_LIST
    [ "${found}" = "1" ] || info "هیچ نمونهٔ RMD روی این سرور ثبت نشده است."
    if [ "${found}" = "1" ]; then
        info "مصرف هر نود: sudo bash install-rmd-node.sh usage (لیست شماره‌دار می‌آید و شماره را انتخاب می‌کنید)"
    fi
}

# ------------------------------------------------------------------------------
# uninstall: فقط همان اتصال یا همان نمونه. سرویس و فایل دیگران و
# اتصال‌های دیگر لمس نمی‌شود.
# ------------------------------------------------------------------------------
# connection_data_dir_removable <fs-data-dir>: the deleted
# connection's whole data dir may move to the backup trash
# (round 12: a custom contained data_dir such as
# <instance>/tenants/acme used to fall into the secret-files-
# only branch and the directory -- usage, applied config,
# tenant data -- was left behind). Only when it is a real
# directory inside this instance and is not instance
# infrastructure (bin/certs/logs/backups/nodes, the shared
# data/ or data/panels/ parents), not an ancestor of any of
# those, and not an ancestor of a surviving connection's
# data_dir/join file or the instance top-level data dir.
# PANEL_* must already hold only the surviving connections.
connection_data_dir_removable() {
    local dir="$1" protected i other
    [ -d "${dir}" ] && [ ! -L "${dir}" ] || return 1
    case "${dir}" in
        "${INST_DIR}/"*) : ;;
        *) return 1 ;;
    esac
    for protected in "${INST_DIR}/data" "${INST_DIR}/data/panels" \
                     "${INST_DIR}/bin" "${INST_DIR}/certs" \
                     "${INST_DIR}/logs" "${INST_DIR}/backups" \
                     "${INST_DIR}/run" "${INST_DIR}/nodes"; do
        # dir is the protected dir or an ancestor of it.
        case "${protected}" in
            "${dir}"|"${dir}/"*) return 1 ;;
        esac
        # dir lives inside infrastructure (data/panels/<name>
        # and other data/<...> subdirs are the connection's
        # own and stay removable).
        case "${protected}" in
            "${INST_DIR}/data"|"${INST_DIR}/data/panels") : ;;
            *)
                case "${dir}" in
                    "${protected}/"*) return 1 ;;
                esac
                ;;
        esac
    done
    other="$(instance_data_fs_dir)"
    case "${other}" in
        "${dir}"|"${dir}/"*) return 1 ;;
    esac
    for i in "${!PANEL_NAMES[@]}"; do
        other="$(config_fs_path "${PANEL_DATA_DIRS[$i]}")"
        case "${other}" in
            "${dir}"|"${dir}/"*) return 1 ;;
        esac
        other="$(config_fs_path "${PANEL_JOIN_FILES[$i]}")"
        case "${other}" in
            "${dir}/"*) return 1 ;;
        esac
    done
    return 0
}
delete_connection() { # delete_connection <gateway> <node>
    VALIDATE_CONFIG=1
    local gateway_name="$1" node_name="$2"
    instance_paths "${gateway_name}"
    [ -f "${INST_MANIFEST}" ] || die "gateway با نام «${gateway_name}» پیدا نشد؛ چیزی حذف نشد."
    acquire_installer_lock
    load_panels
    if ! panel_index "${node_name}" >/dev/null; then
        if legacy_record_exists "${node_name}"; then
            confirm "رکورد قدیمی «${node_name}» از gateway «${gateway_name}» حذف شود؟ gateway و نودهای دیگر دست‌نخورده می‌مانند." \
                || die "حذف لغو شد؛ چیزی تغییر نکرد."
            rm -rf "$(legacy_record_dir "${node_name}")"
            ok "رکورد قدیمی «${node_name}» حذف شد؛ gateway «${gateway_name}» و نودهای دیگر دست‌نخورده ماندند."
            return 0
        fi
        die "نود «${node_name}» روی gateway «${gateway_name}» پیدا نشد؛ چیزی حذف نشد."
    fi
    load_manifest_fields
    TARGET_PANEL_NAME="${node_name}"
    confirm "نود «${node_name}» (پنل خودش: $(panel_url_of "${node_name}")) از gateway «${gateway_name}» حذف شود؟ gateway و نودهای دیگر دست‌نخورده می‌مانند." \
        || die "حذف لغو شد؛ چیزی تغییر نکرد."

    ensure_backups_dir
    local backup_dir="${INST_DIR}/backups/pre-uninstall-${node_name}-$(date +%Y%m%d-%H%M%S)-$$"
    backup_begin "${backup_dir}"
    local snap="${BACKUP_TMP_DIR}"
    backup_copy_validated "${INST_CONFIG}" "${snap}/node.json" 0600 \
        || { rm -rf "${snap}"; die "بکاپ قبل از حذف کامل نشد؛ چیزی حذف نشد. فضای دیسک را بررسی کنید."; }
    backup_copy_validated "${INST_MANIFEST}" "${snap}/manifest.prev" 0600 \
        || { rm -rf "${snap}"; die "بکاپ قبل از حذف کامل نشد؛ چیزی حذف نشد. فضای دیسک را بررسی کنید."; }
    if [ -f "${INST_ENV_FILE}" ]; then
        backup_copy_validated "${INST_ENV_FILE}" "${snap}/node.env" 0600 \
            || { rm -rf "${snap}"; die "بکاپ قبل از حذف کامل نشد؛ چیزی حذف نشد. فضای دیسک را بررسی کنید."; }
    fi
    local join_file data_dir trash_dir=""
    join_file="$(panel_join_fs_file "${node_name}")"
    data_dir="$(panel_data_fs_dir "${node_name}")"
    if [ -f "${join_file}" ]; then
        backup_copy_validated "${join_file}" "${snap}/panel-join-code" 0600 \
            || { rm -rf "${snap}"; die "بکاپ قبل از حذف کامل نشد؛ چیزی حذف نشد. فضای دیسک را بررسی کنید."; }
    else
        : > "${snap}/panel-join-code.absent"
    fi
    backup_finish "${backup_dir}" \
        || { rm -rf "${snap}"; die "بکاپ قبل از حذف کامل نشد؛ چیزی حذف نشد. فضای دیسک را بررسی کنید."; }
    # کد بکاپ‌های قدیمی scrub و pre-connection/pre-uninstall هرس می‌شود؛
    # بکاپ جاری تا پایان حذف برای rollback می‌ماند.
    scrub_backups_join_codes "${backup_dir}"
    prune_backups pre-connection
    prune_backups pre-uninstall "${backup_dir}"
    local was_active=0
    systemctl is-active --quiet "${INST_UNIT}" 2>/dev/null && was_active=1
    TXN_BACKUP_DIR="${backup_dir}"; TXN_WAS_ACTIVE="${was_active}"
    TXN_NODE_NAME="${node_name}"; TXN_DATA_DIR="${data_dir}"
    TXN_TRASH_DIR=""; TXN_SECRET_DIR=""
    arm_txn txn_rollback_delete
    # Prove the gateway stopped before config/data of the
    # deleted connection moves (round 9).
    if [ "${was_active}" = "1" ] && ! stop_verified "${INST_UNIT}"; then
        disarm_txn
        die "سرویس gateway متوقف نشد؛ هیچ اتصالی حذف نشد. وضعیت را ببینید: bash install-rmd-node.sh status --gateway ${gateway_name}"
    fi

    # ورودی همین اتصال از panels[] برداشته می‌شود؛ بقیه عیناً می‌مانند.
    local -a keep_names=() keep_urls=() keep_data=() keep_join=()
    local i
    for i in "${!PANEL_NAMES[@]}"; do
        [ "${PANEL_NAMES[$i]}" = "${node_name}" ] && continue
        keep_names+=("${PANEL_NAMES[$i]}")
        keep_urls+=("${PANEL_URLS[$i]}")
        keep_data+=("${PANEL_DATA_DIRS[$i]}")
        keep_join+=("${PANEL_JOIN_FILES[$i]}")
    done
    PANEL_NAMES=("${keep_names[@]}")
    PANEL_URLS=("${keep_urls[@]}")
    PANEL_DATA_DIRS=("${keep_data[@]}")
    PANEL_JOIN_FILES=("${keep_join[@]}")
    if [ "${#PANEL_NAMES[@]}" -gt 1 ]; then MODE="gateway"; fi

    local secret_dir=""
    if [ "${KEEP_DATA}" != "1" ]; then
        if connection_data_dir_removable "${data_dir}"; then
            # Canonical or custom contained data_dir: the whole
            # directory moves to the backup trash (deleted on
            # success, restored on rollback).
            trash_dir="${backup_dir}/panel-data"
            TXN_TRASH_DIR="${trash_dir}"
            mv -f "${data_dir}" "${trash_dir}"
        else
            # Outside the instance tree (or shared/infrastructure
            # inside it) the directory itself is not ours to
            # delete, but the deleted connection's
            # credential/key/applied-config must not survive:
            # move exactly those known files to the backup
            # (deleted on success, restored on rollback).
            warn "data_dir این اتصال بیرون پوشهٔ نمونه یا مشترک است؛ فقط credential و کلید و وضعیت همان اتصال از آن برداشته می‌شود: ${data_dir}"
            secret_dir="${backup_dir}/panel-secrets"
            TXN_SECRET_DIR="${secret_dir}"
            mkdir -p "${secret_dir}"; chmod 0700 "${secret_dir}"
            local sf
            for sf in ${CONNECTION_SECRET_FILES}; do
                if [ -f "${data_dir}/${sf}" ] && [ ! -L "${data_dir}/${sf}" ]; then
                    mv -f "${data_dir}/${sf}" "${secret_dir}/${sf}"
                fi
            done
        fi
    else
        # داده می‌ماند تا نصب دوباره با همان نام ممکن باشد، ولی کد
        # یک‌بارمصرف و credential/کلید/وضعیت اتصال حذف‌شده نمی‌ماند؛
        # وگرنه نصب دوبارهٔ همان نام با هویت قبلی «وصل‌شده» دیده
        # می‌شود و کد تازه‌اش مصرف نمی‌شود. تا موفقیت حذف، این
        # فایل‌ها در بکاپ جاری نگه داشته می‌شوند تا rollback
        # آن‌ها را برگرداند. data_dir بیرون نمونه هم همین حکم را دارد.
        if [ -L "${join_file}" ]; then
            rm -f "${join_file}"
        elif [ -e "${join_file}" ]; then
            : > "${join_file}" 2>/dev/null || rm -f "${join_file}"
            chmod 0600 "${join_file}" 2>/dev/null || true
        fi
        secret_dir="${backup_dir}/panel-secrets"
        TXN_SECRET_DIR="${secret_dir}"
        mkdir -p "${secret_dir}"
        chmod 0700 "${secret_dir}"
        local sf
        for sf in ${CONNECTION_SECRET_FILES}; do
            if [ -f "${data_dir}/${sf}" ] && [ ! -L "${data_dir}/${sf}" ]; then
                mv -f "${data_dir}/${sf}" "${secret_dir}/${sf}"
            fi
        done
        if [ "${node_name}" = "${INST_NAME}" ] \
            && [ -f "${INST_CREDENTIAL_FILE}" ]; then
            mv -f "${INST_CREDENTIAL_FILE}" \
                "${secret_dir}/instance-credential.json"
        fi
    fi

    write_node_config "${INST_CONFIG}"
    JOIN_STATE="$(derive_join_state)"
    write_manifest

    local restart_ok=1
    if [ "${#PANEL_NAMES[@]}" -eq 0 ]; then
        stop_verified "${INST_UNIT}" || restart_ok=0
        systemctl disable "${INST_UNIT}" >/dev/null 2>&1 || true
    elif [ "${was_active}" = "1" ] || node_joined || join_code_stored; then
        enable_or_warn "${INST_UNIT}"
        if ! systemctl restart "${INST_UNIT}" || ! service_stays_up; then
            restart_ok=0
        fi
    fi
    if [ "${restart_ok}" != "1" ]; then
        warn "gateway بعد از حذف بالا نیامد؛ کانفیگ و دادهٔ قبلی برمی‌گردد تا نودهای دیگر آسیب نبینند…"
        txn_rollback_delete
        disarm_txn
        die "حذف نود «${node_name}» ناموفق بود و gateway به وضعیت قبلی برگشت؛ نودهای دیگر حفظ شدند."
    fi
    if [ -n "${trash_dir}" ] && [ -d "${trash_dir}" ]; then
        rm -rf "${trash_dir}"
    fi
    if [ -n "${secret_dir}" ] && [ -d "${secret_dir}" ]; then
        rm -rf "${secret_dir}"
    fi
    # موفقیت: کد اتصال از همهٔ بکاپ‌ها scrub و بکاپ‌ها هرس می‌شوند.
    scrub_backups_join_codes
    prune_backups pre-connection
    prune_backups pre-uninstall
    disarm_txn
    if legacy_record_exists "${node_name}"; then
        rm -rf "$(legacy_record_dir "${node_name}")"
    fi
    if [ "${KEEP_DATA}" = "1" ]; then
        ok "نود «${node_name}» از gateway «${gateway_name}» حذف شد؛ داده‌اش ماند و کد و credentialش پاک شد تا نصب دوباره با همان نام ممکن باشد. gateway و نودهای دیگر دست‌نخورده ماندند."
    else
        ok "نود «${node_name}» از gateway «${gateway_name}» حذف شد؛ gateway و نودهای دیگر دست‌نخورده ماندند."
    fi
    if [ "${#PANEL_NAMES[@]}" -eq 0 ]; then
        info "دیگر اتصالی روی این gateway نیست و سرویسش خاموش شد؛ نود تازه با install و پنل و کد خودش اضافه می‌شود."
    fi
}

cmd_uninstall() {
    require_root
    valid_name "${NAME}" || die "نام نود معتبر نیست."
    if [ "${INSTANCE_EXPLICIT}" = "1" ] && [ -n "${GATEWAY}" ]; then
        die "--instance و --gateway با هم نمی‌شوند؛ چیزی حذف نشد. برای حذف کل نمونه: uninstall --instance --name <نام-نمونه> — برای حذف فقط یک اتصال: uninstall --gateway <نام-gateway> --name <نام-نود>"
    fi
    if [ -n "${GATEWAY}" ]; then
        valid_name "${GATEWAY}" || die "نام gateway معتبر نیست."
        delete_connection "${GATEWAY}" "${NAME}"
        return 0
    fi

    instance_paths "${NAME}"
    if [ -f "${INST_MANIFEST}" ] && [ "${INSTANCE_EXPLICIT}" != "1" ]; then
        # Ambiguous name (round 15): an instance AND a
        # connection on another gateway share this name. The
        # old shape silently deleted the WHOLE instance.
        ambiguous_name_gateways "${NAME}"
        if [ -n "${AMBIG_GATEWAYS}" ]; then
            local amb_cmds="" g
            for g in ${AMBIG_GATEWAYS}; do
                amb_cmds="${amb_cmds}
  sudo bash install-rmd-node.sh uninstall --gateway ${g} --name ${NAME}"
            done
            die "نام «${NAME}» مبهم است: هم نمونه‌ای با این اسم هست، هم اتصالی با همین اسم روی gateway دیگری (${AMBIG_GATEWAYS})؛ چیزی حذف نشد. برای حذف کل نمونهٔ «${NAME}» و همهٔ اتصال‌هایش: sudo bash install-rmd-node.sh uninstall --instance --name ${NAME} — برای حذف فقط اتصال «${NAME}» از gateway خودش:${amb_cmds}"
        fi
        instance_paths "${NAME}"
    fi
    if [ ! -f "${INST_MANIFEST}" ]; then
        if [ "${INSTANCE_EXPLICIT}" = "1" ]; then
            die "نمونه‌ای با نام «${NAME}» پیدا نشد؛ چیزی حذف نشد."
        fi
        if find_panel_connection "${NAME}"; then
            if [ "${CONN_COUNT}" -gt 1 ]; then
                die "نود «${NAME}» روی چند gateway هست؛ gateway را با --gateway مشخص کنید. چیزی حذف نشد."
            fi
            delete_connection "${CONN_GATEWAY}" "${NAME}"
            return 0
        fi
        if find_legacy_record "${NAME}"; then
            delete_connection "${LEGACY_GATEWAY}" "${NAME}"
            return 0
        fi
        die "نمونه‌ای با نام «${NAME}» پیدا نشد؛ چیزی حذف نشد."
    fi
    local cfg_snapshot
    cfg_snapshot="$(config_snapshot_hash)"
    load_panels
    local mode i
    mode="$(manifest_get "${INST_MANIFEST}" mode)"
    if [ "${#PANEL_NAMES[@]}" -gt 1 ]; then mode="gateway"; fi
    if [ "${#PANEL_NAMES[@]}" -gt 0 ]; then
        warn "حذف نمونهٔ «${NAME}» همهٔ اتصال‌هایش را پاک می‌کند:"
        for i in "${!PANEL_NAMES[@]}"; do
            warn "  - نود «${PANEL_NAMES[$i]}» (پنل خودش: ${PANEL_URLS[$i]})"
        done
        warn "برای حذف فقط یک نود: uninstall --gateway ${NAME} --name <نام-نود>"
    fi
    acquire_installer_lock
    require_config_unchanged "${cfg_snapshot}"
    confirm "نمونهٔ «${NAME}» (${mode}) حذف شود؟ فقط سرویس و فایل‌های همین نمونه پاک می‌شود." \
        || die "حذف لغو شد؛ چیزی تغییر نکرد."

    local was_active=0
    systemctl is-active --quiet "${INST_UNIT}" 2>/dev/null && was_active=1
    # Archive space BEFORE stopping anything (round 15): a
    # full /root discovered after the stop left the node down
    # for an uninstall that then aborted. Estimate the
    # uncompressed size of everything the archive will hold.
    if [ "${KEEP_DATA}" != "1" ]; then
        local archive_dir_pre="${ROOT}/root/rmd-node-backups"
        if ! mkdir -p "${archive_dir_pre}" 2>/dev/null; then
            die "پوشهٔ آرشیو پیش از حذف (${archive_dir_pre#${ROOT}}) ساخته نشد؛ سرویس متوقف نشد و چیزی حذف نشد. فضای دیسک و دسترسی /root را بررسی کنید."
        fi
        chmod 0700 "${archive_dir_pre}" 2>/dev/null || true
        local need_kb=16384 free_kb member_kb _m
        for _m in "${INST_DIR}" "${INST_ETC}"; do
            if [ -e "${_m}" ]; then
                member_kb="$(du -sk "${_m}" 2>/dev/null | awk '{print $1}')"
                case "${member_kb}" in ''|*[!0-9]*) member_kb=0 ;; esac
                need_kb=$((need_kb + member_kb))
            fi
        done
        free_kb="$(df -Pk "${archive_dir_pre}" 2>/dev/null | awk 'NR==2 {print $4}')"
        case "${free_kb}" in
            ''|*[!0-9]*)
                warn "فضای آزاد دیسک آرشیو خوانده نشد؛ حذف ادامه پیدا می‌کند ولی آرشیو ممکن است کامل نشود." ;;
            *)
                if [ "${free_kb}" -lt "${need_kb}" ]; then
                    die "فضای آزاد برای آرشیو پیش از حذف کافی نیست (حدود ${need_kb}KB لازم است، ${free_kb}KB آزاد است)؛ سرویس متوقف نشد و چیزی حذف نشد. فضای /root را آزاد کنید و دوباره اجرا کنید."
                fi ;;
        esac
    fi
    # Stop watcher, updater and service and PROVE they stopped before
    # deleting anything: a running updater could reinstall the binary
    # mid-uninstall, and a service that ignored stop would keep
    # 53/80/443 with its files gone.
    stop_verified "${INST_UPDATE_PATH_UNIT}" || true
    stop_verified "${INST_UPDATE_UNIT}" || true
    if ! stop_verified "${INST_UNIT}"; then
        die "سرویس نمونهٔ «${NAME}» متوقف نشد؛ چیزی حذف نشد. وضعیت را ببینید: systemctl status ${INST_UNIT}"
    fi
    systemctl disable "${INST_UPDATE_PATH_UNIT}" \
        "${INST_UPDATE_UNIT}" >/dev/null 2>&1 || true
    systemctl disable "${INST_UNIT}" >/dev/null 2>&1 || true
    # Round 13: a manual start during uninstall must not
    # resurrect the daemon over half-deleted files.
    if systemctl is-active --quiet "${INST_UNIT}" 2>/dev/null; then
        die "سرویس نمونه دوباره دستی فعال شده است؛ حذف متوقف شد و چیزی پاک نشد. اول سرویس را متوقف کنید و دوباره اجرا کنید."
    fi
    # Round 14: full delete archives BEFORE the unit files
    # and etc dir are removed. The old order deleted them
    # first and then, when the archive failed, claimed
    # "nothing was deleted" over a half-uninstalled node.
    # On archive failure the units are re-enabled and the
    # service restarted if it was running, and the message
    # says exactly that.
    local archive_file=""
    if [ "${KEEP_DATA}" != "1" ]; then
        local archive_dir="${ROOT}/root/rmd-node-backups"
        mkdir -p "${archive_dir}" 2>/dev/null || true
        chmod 0700 "${archive_dir}" 2>/dev/null || true
        archive_file="$(mktemp "${archive_dir}/rmd-node-${NAME}-$(date +%Y%m%d%H%M%S)-XXXXXX.tar.gz" 2>/dev/null || true)"
        local archive_ok=0
        if [ -n "${archive_file}" ]; then
            chmod 0600 "${archive_file}"
            local -a archive_members=("opt/rmd-node-${NAME}")
            [ -e "${INST_ETC}" ] && archive_members+=("etc/rmd-node-${NAME}")
            local _unit_file
            for _unit_file in "${INST_UNIT}" "${INST_UPDATE_UNIT}" "${INST_UPDATE_PATH_UNIT}"; do
                [ -e "${ROOT}/etc/systemd/system/${_unit_file}" ] \
                    && archive_members+=("etc/systemd/system/${_unit_file}")
            done
            if tar -czf "${archive_file}" \
                    --exclude='*/join-code' --exclude='join-code' \
                    --exclude='*/panel-join-code' --exclude='panel-join-code' \
                    -C "${ROOT:-/}" "${archive_members[@]}" 2>/dev/null \
                && tar -tzf "${archive_file}" >/dev/null 2>&1 \
                && fsync_archive "${archive_file}"; then
                # Round 18: archive file + parent dir durable
                # BEFORE anything is deleted (strict, and without
                # python3 too via sync).
                archive_ok=1
            fi
        fi
        if [ "${archive_ok}" != "1" ]; then
            [ -n "${archive_file}" ] && rm -f "${archive_file}"
            # Report the REAL restart outcome (round 15): the
            # old message claimed the service was back even
            # when enable/restart had failed.
            local enable_ok=1 restart_state=""
            systemctl enable "${INST_UNIT}" "${INST_UPDATE_UNIT}" \
                "${INST_UPDATE_PATH_UNIT}" >/dev/null 2>&1 || enable_ok=0
            if [ "${was_active}" = "1" ]; then
                if systemctl restart "${INST_UNIT}" >/dev/null 2>&1 \
                    && systemctl is-active --quiet "${INST_UNIT}" 2>/dev/null; then
                    restart_state="سرویس دوباره فعال و در حال اجراست"
                else
                    restart_state="سرویس دوباره بالا نیامد؛ وضعیت را ببینید: systemctl status ${INST_UNIT}"
                fi
            else
                restart_state="سرویس خاموش ماند (پیش از حذف هم خاموش بود)"
            fi
            [ "${enable_ok}" = "1" ] \
                || restart_state="${restart_state}؛ فعال‌سازی خودکار یونیت‌ها برای بوت هم ناموفق بود: systemctl enable ${INST_UNIT}"
            die "آرشیو پیش از حذف کامل نشد؛ حذف انجام نشد، یونیت‌ها و etc و دادهٔ نمونه سر جایشان ماندند و ${restart_state}. فضای دیسک /root را بررسی کنید و دوباره اجرا کنید."
        fi
        if systemctl is-active --quiet "${INST_UNIT}" 2>/dev/null; then
            die "سرویس نمونه دوباره دستی فعال شده است؛ حذف متوقف شد و یونیت‌ها و داده پاک نشدند. آرشیو پیش از حذف در ${archive_file#${ROOT}} ماند."
        fi
    fi
    rm -f "${INST_UNIT_FILE}" "${INST_UPDATE_UNIT_FILE}" "${INST_UPDATE_PATH_FILE}"
    systemctl daemon-reload >/dev/null 2>&1 || true
    rm -rf "${INST_ETC}"
    if [ "${KEEP_DATA}" = "1" ]; then
        # A staged update left in kept data would fire the moment the
        # path watcher is recreated on reinstall — possibly an old or
        # already-failed binary. It is not data worth keeping.
        rm -f "$(instance_data_fs_dir)/rmd-node.update" \
              "$(instance_data_fs_dir)/update-staged.json" \
              "$(instance_data_fs_dir)/update-staged.json.failed" \
              "$(instance_data_fs_dir)/reinstall-request.json" \
              "$(instance_data_fs_dir)/reinstall-request.json.processing" \
              "$(instance_data_fs_dir)/reinstall-request.json.bad" \
              "$(instance_data_fs_dir)/reinstall-request.json.processing.bad" \
              "$(instance_data_fs_dir)/reinstall-result.json" \
              "$(instance_data_fs_dir)"/reinstall-result-*.json \
              "$(instance_data_fs_dir)/reinstall-cooldown.json"
        for i in "${!PANEL_NAMES[@]}"; do
            scrub_panel_join_code "${PANEL_NAMES[$i]}"
        done
        # کد اتصال از بکاپ‌های داخل دادهٔ نگه‌داشته‌شده هم scrub و
        # pre-connection/pre-uninstall هرس می‌شود.
        scrub_backups_join_codes
        prune_backups pre-connection
        prune_backups pre-uninstall
        # manifest به نشان keep-data تبدیل می‌شود (نه حذف): نمونه از
        # list/status می‌رود، ولی نصب دوباره با همان نام دادهٔ خودش را
        # می‌شناسد و از همان کانفیگ/credential ادامه می‌دهد.
        mv -f "${INST_MANIFEST}" "${INST_KEEP_DATA_FILE}"
        chmod 0600 "${INST_KEEP_DATA_FILE}"
        ok "سرویس نمونهٔ «${NAME}» حذف شد؛ کانفیگ و داده در ${INST_DIR_REAL} ماند (کدهای یک‌بارمصرف پاک شدند) و نصب دوباره با همان نام ممکن است: sudo bash install-rmd-node.sh install --name ${NAME}"
    else
        rm -rf "${INST_DIR}"
        ok "نمونهٔ «${NAME}» به‌طور کامل حذف شد. آرشیو پیش از حذف (بدون کد اتصال، با یونیت‌ها و etc): ${archive_file#${ROOT}}"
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
        preflight|install|reinstall|join|update|restart|status|usage|logs|uninstall|list)
            COMMAND="$1"; shift ;;
        -h|--help)
            usage; exit 0 ;;
        *)
            die "دستور ناشناخته: $1 (راهنما: --help)" ;;
    esac

    while [ $# -gt 0 ]; do
        case "$1" in
            --name)    [ $# -ge 2 ] || die "برای --name مقدار بدهید."; NAME="$2"; NAME_GIVEN=1; shift 2 ;;
            --gateway) [ $# -ge 2 ] || die "برای --gateway مقدار بدهید."; GATEWAY="$2"; shift 2 ;;
            --instance) INSTANCE_EXPLICIT=1; shift ;;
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
            --panel-url) [ $# -ge 2 ] || die "برای --panel-url مقدار بدهید."; PANEL_URL="$2"; PANEL_URL_GIVEN=1; shift 2 ;;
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
            --new-token) NEW_TOKEN=1; NEW_TOKEN_GIVEN=1; shift ;;
            --new-token-panel) [ $# -ge 2 ] || die "برای --new-token-panel مقدار بدهید."; NEW_TOKEN_PANEL="$2"; shift 2 ;;
            --yes)     ASSUME_YES=1; shift ;;
            -h|--help) usage; exit 0 ;;
            *) die "گزینهٔ ناشناخته: $1 (راهنما: --help)" ;;
        esac
    done

    if [ "${NEW_TOKEN}" = "1" ] && [ "${COMMAND}" != "reinstall" ]; then
        die "--new-token فقط در نصب مجدد (reinstall) است و چیزی تغییر نکرد؛ برای توکن جدید بزنید: sudo bash install-rmd-node.sh reinstall --name <نام-نود> --yes --new-token — بدون آن همان توکن قبلی نگه داشته می‌شود."
    fi
    if [ -n "${NEW_TOKEN_PANEL}" ] && { [ "${COMMAND}" != "reinstall" ] || [ "${NEW_TOKEN}" != "1" ]; }; then
        die "--new-token-panel فقط همراه reinstall --new-token است و چیزی تغییر نکرد."
    fi
    if [ -n "${NEW_TOKEN_PANEL}" ] && ! valid_name "${NEW_TOKEN_PANEL}"; then
        die "نام اتصال --new-token-panel معتبر نیست و چیزی تغییر نکرد."
    fi

    # Mutating commands take the per-instance lock inside,
    # after the instance is resolved (a connection name resolves
    # to its gateway) and after read-only preflight: a port
    # conflict must stop before ANY file is created, including
    # the lock file itself.
    case "${COMMAND}" in
        preflight)
            [ -n "${NAME}" ] || NAME="node1"
            valid_name "${NAME}" || die "نام نمونه معتبر نیست."
            if [ -n "${BIND_IP}" ]; then
                valid_ipv4 "${BIND_IP}" || die "IP معتبر نیست: «${BIND_IP}». بدون --ip اجرا کنید تا IP خودکار تشخیص داده شود."
            fi
            resolve_bind_ip
            resolve_domain
            # اگر روی این IP از قبل gateway هست و اسم تازه است، نصب یعنی
            # اتصال جدا به همان درگاه مشترک، نه تعارض پورت.
            instance_paths "${NAME}"
            if [ -n "${GATEWAY}" ]; then
                ADD_TO_GATEWAY="${GATEWAY}"
            elif [ ! -f "${INST_MANIFEST}" ] \
                && ! { [ "${MODE_GIVEN}" = "1" ] && [ "${MODE}" = "standalone" ]; } \
                && find_instance_on_ip "${BIND_IP}" "${NAME}"; then
                ADD_TO_GATEWAY="${FOUND_INSTANCE}"
                MODE="gateway"
            fi
            instance_paths "${NAME}"
            run_preflight
            if [ -n "${ADD_TO_GATEWAY}" ]; then
                info "این فقط بررسی بود؛ هیچ چیزی تغییر نکرد و کد مصرف نشد. برای نصب نود تازه: sudo bash install-rmd-node.sh install (اسم نود، آدرس پنل همان مشتری و کد همان مشتری پرسیده می‌شود و اتصال جدا به gateway «${ADD_TO_GATEWAY}» اضافه می‌شود)"
            else
                info "این فقط بررسی بود؛ هیچ چیزی تغییر نکرد و کد مصرف نشد. برای نصب: sudo bash install-rmd-node.sh install --mode ${MODE} (اسم نود، آدرس پنل همان مشتری و کد همان مشتری پرسیده می‌شود)"
            fi
            ;;
        install)
            prompt_node_name
            cmd_install
            ;;
        reinstall)
            # بدون --name نمونهٔ نصب‌شده خودکار پیدا می‌شود؛ اسم پیش‌فرض
            # node1 اینجا اعمال نمی‌شود تا نمونهٔ اشتباه دست نخورد.
            cmd_reinstall
            ;;
        usage)
            if [ "${DRY_RUN}" = "1" ]; then
                die "--dry-run فقط برای preflight و install و reinstall است."
            fi
            cmd_usage
            ;;
        join|update|restart|status|logs|uninstall)
            if [ "${DRY_RUN}" = "1" ]; then
                die "--dry-run فقط برای preflight و install و reinstall است."
            fi
            [ -n "${NAME}" ] || NAME="node1"
            case "${COMMAND}" in
                join) cmd_join ;;
                update) cmd_update ;;
                restart) cmd_restart ;;
                status) cmd_status ;;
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
# دستور مدیریت rmd (منوی فارسی): فقط بعد از install/join/update موفق و
# به‌صورت اتمیک — دانلود در فایل موقت همان پوشه، بررسی syntax، بعد
# rename؛ دانلود ناقص دستور فعلی را خراب نمی‌کند و دستورهای فقط‌خواندنی
# (status/list/usage/logs/preflight/dry-run) هیچ چیزی را عوض نمی‌کنند.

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
    # Pin the CLI to the release of the binary this operation
    # installed (round 8), verified against that release's
    # SHA256SUMS.txt fetched once. The old shape fetched
    # rmd.sh from "latest" with no checksum at all, pairing an
    # arbitrary newer CLI with this node binary.
    local dest_dir="${ROOT}/usr/local/bin" tmp="" sums="" want="" got="" tag=""
    if [ -n "${INST_DIR:-}" ] && [ -f "${INST_DIR}/bin/rmd-node" ]; then
        tag="$(run_instance_binary -version 2>/dev/null \
            | grep -oE 'v[0-9]+\.[0-9]+\.[0-9]+' | head -n 1 || true)"
    fi
    case "${tag}" in
        v[0-9]*.[0-9]*.[0-9]*) : ;;
        *) return 1 ;;
    esac
    # Never downgrade the shared CLI (round 15): an older
    # node installer used to overwrite a newer rmd installed
    # by a newer panel/node release.
    local existing_cli_version
    existing_cli_version="$(rmd_cli_installed_version "${dest_dir}/rmd")"
    if [ -n "${existing_cli_version}" ] \
        && rmd_cli_version_newer "${existing_cli_version}" "${tag}"; then
        echo "دستور مدیریت rmd موجود (${existing_cli_version}) از نسخهٔ این نصب (${tag}) تازه‌تر است و دست نخورد."
        return 0
    fi
    local base="https://github.com/RMDxRambod/RMD-Panel/releases/download/${tag}"
    mkdir -p "${dest_dir}" 2>/dev/null || return 1
    tmp="$(mktemp "${dest_dir}/.rmd.XXXXXX" 2>/dev/null || true)"
    [ -n "${tmp}" ] || return 1
    sums="$(mktemp "${dest_dir}/.rmd-sums.XXXXXX" 2>/dev/null || true)"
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
        if mv -f "${tmp}" "${dest_dir}/rmd"; then
            echo 'دستور مدیریت: rmd'
            return 0
        fi
    fi
    rm -f "${tmp}"
    return 1
}
case "${COMMAND}" in
    install|reinstall|join|update)
        if [ "${DRY_RUN}" != "1" ] && ! install_rmd_cli; then
            warn "دستور مدیریت rmd نصب/به‌روز نشد (دانلود ناموفق)؛ نسخهٔ قبلی اگر بود دست نخورد. نود نصب شده است و بعداً با اجرای دوبارهٔ update دستور rmd هم می‌آید."
        fi
        ;;
esac
