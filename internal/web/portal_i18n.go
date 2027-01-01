package web

import (
	"net/http"
	"strconv"
	"strings"
)

// The subscriber portal is the one page in this project a customer sees, and the two
// things it could not do until now were speak English and render in light. Both were
// blocked by the same fact: every string on it was a Persian literal inside the two
// template constants, and the page has no JavaScript it can rely on — the error page
// deliberately carries no <script> at all, because a portal that cannot report a bad
// token without scripting is a portal that reports nothing to the person most likely
// to have scripting off. So the language and the theme are both resolved on the
// server, before the template runs, and every literal moved in here.
//
// Persian stays the default. That is not sentiment: internal/web/portal_test.go builds
// every request with nothing but a RemoteAddr — no Accept-Language, no cookie, no
// query — and asserts Persian in the rendered body, which is the encoded form of the
// real audience. English is what a request asks for, never what it gets by accident.

const (
	portalLangFa = "fa"
	portalLangEn = "en"

	portalThemeDark  = "dark"
	portalThemeLight = "light"

	// Both preferences are stored client-side and read back on the next visit. They are
	// deliberately not HttpOnly — nothing secret is in them and a future script may want
	// to read them. Secure is set only when the page was reached over TLS: a Secure
	// cookie on a plain-http panel would never be stored, silently undoing the choice on
	// every page load, so it is gated on r.TLS rather than unconditional.
	portalLangCookie  = "wpdns_lang"
	portalThemeCookie = "wpdns_theme"

	// A subscriber sets this once. The cookie outliving the subscription is harmless;
	// the cookie expiring inside it means the page flips language on its own.
	portalPrefMaxAge = 365 * 24 * 60 * 60
)

// portalText is every word the portal shows, in one language. Two rules hold it
// together, both checked by TestPortalTextBundlesAreCompleteAndUsed:
//
//   - no field may be empty in either bundle, and the slices must be the same length in
//     both. A missing translation on this page is not a blank — it is a step of a DNS
//     setup guide that silently is not there, which is worse than the English original.
//   - purely technical strings are NOT here. "Primary DNS (IPv4)", "DNS over TLS (DoT)"
//     and the address values themselves stay literal in the template, because they are
//     the same in both languages and a translated copy of each is one more thing to
//     drift.
type portalText struct {
	// Page chrome.
	DocTitle    string // <title> of the portal page
	ErrDocTitle string // <title> of the error page
	// NeutralTitle is the brand heading when no brand may show
	// (reseller-owned client without a brand name, unknown token):
	// it follows the page language, never a fixed Persian literal.
	NeutralTitle string
	// Subtitle is the line under the brand heading. It names the product and the
	// engine, with the running version templated in at render time so a released
	// build never advertises a stale one. The heading itself is the operator's own
	// Title from the subscription settings (see portalData.Title), not a translated
	// string — a reseller's brand is the same in every language they sell in.
	Subtitle     string
	PillActive   string
	PillInactive string
	// PillExpired replaces the active pill in an open tab the moment
	// the countdown reaches zero (portal.js reads it from a data- attr).
	PillExpired  string
	ThemeToLight string // label of the link that switches TO light
	ThemeToDark  string // label of the link that switches TO dark
	ThemeHint    string // title/aria-label on the theme link
	LangHint     string // title/aria-label on the language link

	// What just happened, shown as the line under the topbar or on the error card.
	StatusRegistered string
	StatusConfirmed  string
	StatusPreview    string
	ErrExpiredTitle  string
	ErrExpiredNote   string
	// Generic unavailable: shown when the service cannot be offered
	// right now, with no reason disclosed to the subscriber.
	ErrUnavailableTitle string
	ErrUnavailableNote  string
	LabelProfile        string
	ProfileGaming       string
	ErrInvalidTitle     string
	ErrInvalidNote      string
	ErrIPLabel          string

	// Identity card.
	CardIdentity string
	LabelAccount string
	LabelUUID    string
	CopiedUUID   string
	BtnCopy      string

	// IP card.
	CardIPStatus    string
	PillBound       string
	PillUnbound     string
	LabelDetectedIP string
	HintModem       string

	// Traffic card. WordRemaining, Unlimited, LifetimeLabel and the three cycle names are
	// formatted in Go rather than in the template, because each is glued to a number.
	CardTraffic    string
	LabelRemaining string
	LabelAutoRenew string
	PillQuotaSpent string
	WordRemaining  string
	Unlimited      string
	LifetimeLabel  string
	CycleDaily     string
	CycleWeekly    string
	CycleMonthly   string

	// Countdown card.
	CardCountdown string
	UnitDays      string
	UnitHours     string
	UnitMins      string
	LabelEndDate  string

	// Policies card.
	CardPolicies string
	PolicyAll    string
	// PolicyNone: no game is actually enabled for this subscription
	// (explicit selection with only locked/unknown/disabled entries,
	// or inheritance over a server with every game off).
	PolicyNone string

	// Endpoints card.
	CardEndpoints  string
	HintTapCopy    string
	CopiedPrimary  string
	SingleDNSNote  string
	SingleDNSShort string
	// EndpointsNotReady replaces the copy cards when no usable
	// plain-DNS address may be advertised (round 18): an honest
	// "not ready" instead of 127.0.0.1 or a hostname.
	EndpointsNotReady string

	// Setup guide. One slice per device, one element per numbered step; the DNS values
	// live in a .snippet block after the list rather than mid-sentence, which is what
	// lets a step be a plain translatable string and keeps every address LTR-isolated
	// and copy-shaped instead of buried in prose.
	CardGuide      string
	GuideSteps     []string
	GuideNotes     []string
	GuideArrowNote string
	GuideTabsAria  string
	TabPs          string
	TabXbox        string
	TabSwitch      string
	TabWindows     string
	TabApple       string
	TabAndroid     string
	TabRouter      string
	TabHelp        string
	HelpSteps      []string

	PsTitle     string
	PsSteps     []string
	XboxTitle   string
	XboxSteps   []string
	SwitchTitle string
	SwitchSteps []string
	WinTitle    string
	WinSteps    []string
	RouterTitle string
	RouterSteps []string

	// Apple and Android are two platforms each, not two ordered procedures, so they read
	// as paragraphs. Android's first line is the one that matters: Private DNS takes a
	// hostname and refuses an IP address, and the old markup offered it "<server>:853",
	// which cannot work on any Android device at all.
	AppleTitle   string
	ApplePhone   string
	AppleMac     string
	AndroidTitle string
	// AndroidNoDomain replaces the hostname snippet when no domain is configured.
	// Android's Private DNS field rejects an IP address, so printing one there
	// would be an instruction that cannot be followed.
	AndroidNoDomain string
	// Private DNS card + Android mobile-data/Wi-Fi split +
	// DNS connection test (1.0.69). Same labels as the panel
	// Guide and the host panel.
	CardPrivateDNS      string
	LabelPrivateDNSHost string
	PrivateDNSReady     string
	PrivateDNSNotReady  string
	CopiedPrivateDNS    string
	CertStatusValid     string
	CertStatusExpired   string
	CertStatusMissing   string
	CertStatusNotCover  string
	CertStatusListener  string
	AndroidMobileTitle  string
	AndroidMobileSteps  []string
	AndroidWifiTitle    string
	AndroidWifiSteps    []string
	AndroidChangerNote  string
	AndroidLeakNote     string
	CardDNSTest         string
	BtnDNSTest          string
	DNSTestSeen         string
	DNSTestNotSeen      string
	DNSTestLast         string
	DNSTestProtocol     string
	DNSTestCurrentIP    string
	DNSTestRegistered   string
	DNSTestUnregistered string
	DNSTestScope        string
	DNSTestTransports   string

	// The four strings js/portal.js shows. They are bundle fields rather than literals
	// inside the script for the same reason the rest of this file exists — the script is
	// one file served to a Persian and an English reader alike, and it cannot ask the
	// server which one it is talking to. The template renders them onto data- attributes
	// (#toast and #traffic-remaining) and the script reads them back, so there is one
	// spelling of each message and it is chosen by the same negotiation as the page.
	//
	// WordRemaining and Unlimited above are deliberately *not* duplicated here: the
	// script re-renders the traffic figures after a sync, and reusing the very fields Go
	// used for the first paint is what stops the wording changing under the subscriber
	// when they press the button.
	MsgCopied   string
	MsgCopyFail string

	// The register card (Phase B): where the subscriber pastes the
	// out-of-band secret and presses the one write the portal still offers.
	CardRegister        string
	LabelSecret         string
	PlaceholderSecret   string
	LabelManualIP       string
	PlaceholderManualIP string
	BtnRegister         string
	HintSecret          string
	HintNoPassword      string
	MsgRegisterOK       string
	// MsgRegisterReplaced: the new address displaced the oldest
	// registered one at the device cap (no buyer delete-IP path).
	MsgRegisterReplaced string
	// MsgRegisterAlready: this exact address was already bound.
	MsgRegisterAlready string
	MsgRegisterFail    string
	MsgRegisterDenied  string
	// One line per machine-readable `reason` the registration API can return.
	// The portal is bilingual and the API answers in English, so these are what
	// the subscriber actually reads when a bind is refused: telling someone with
	// a lapsed plan that their secret was wrong sends them to the wrong problem.
	MsgRegisterSuspended string
	// Empty secret field / secret never issued: the two states that
	// used to collapse into the ambiguous generic failure. Both say
	// exactly where the secret comes from (the seller / delivery
	// card), never "check the secret and address".
	MsgSecretEmpty      string
	MsgSecretNotIssued  string
	MsgRegisterExpired  string
	MsgRegisterQuota    string
	MsgRegisterConflict string
	StatusOverview      string
}

// portalFa is the default bundle. Where a term is one an operator will also read in
// English inside a console menu — Account Name, Detected IP, Days — it is kept
// alongside the Persian rather than replaced by it, because the subscriber is about to
// go looking for that exact English word in a PlayStation settings screen.
var portalFa = portalText{
	DocTitle:     "اشتراک هوشمند",
	ErrDocTitle:  "خطا در اشتراک",
	NeutralTitle: "اشتراک",
	Subtitle:     "WhitePrivateDns %s • سرویس دامنه‌شکن کم‌تأخیر",
	PillActive:   "فعال",
	PillInactive: "غیرفعال",
	PillExpired:  "منقضی",
	ThemeToLight: "حالت روشن",
	ThemeToDark:  "حالت تیره",
	ThemeHint:    "تغییر پوستهٔ روشن/تیره",
	LangHint:     "Switch this page to English",

	StatusRegistered: "آی‌پی جدید شما با موفقیت ثبت و همگام شد!",
	StatusConfirmed:  "آی‌پی شما تأیید شد و اشتراک فعال است.",
	StatusPreview: "این لینک توسط پیش‌نمایش پیام‌رسان یا مرورگر باز شده و آی‌پی شما ثبت نشد. " +
		"برای اتصال، دکمهٔ «ثبت آی‌پی من» را در بالای همین صفحه بزنید.",
	ErrExpiredTitle:     "اعتبار اشتراک شما به پایان رسیده است",
	ErrExpiredNote:      "برای ادامهٔ استفاده با ارائه‌دهندهٔ سرویس در تماس باشید.",
	ErrUnavailableTitle: "سرویس در حال حاضر در دسترس نیست",
	ErrUnavailableNote:  "لطفاً بعداً دوباره تلاش کنید یا با ارائه‌دهندهٔ سرویس در تماس باشید.",
	LabelProfile:        "پروفایل اشتراک:",
	ProfileGaming:       "گیمینگ",
	ErrInvalidTitle:     "لینک اشتراک نامعتبر است",
	ErrInvalidNote:      "این لینک اشتراک معتبر نیست یا منقضی شده است.",
	ErrIPLabel:          "آی‌پی شناسایی‌شده شما:",

	CardIdentity: "مشخصات اشتراک",
	LabelAccount: "نام کاربر (Account Name):",
	LabelUUID:    "شناسه UUID:",
	CopiedUUID:   "UUID کپی شد!",
	BtnCopy:      "کپی",

	CardIPStatus:    "وضعیت اتصال آی‌پی (IP Status)",
	PillBound:       "ثبت‌شده",
	PillUnbound:     "ثبت‌نشده",
	LabelDetectedIP: "آی‌پی شناسایی‌شده (Detected IP):",
	HintModem: "هر بار که مودم یا اینترنت شما قطع و وصل شود، آی‌پی عوض می‌شود. " +
		"در آن صورت کافی است همین صفحه را باز کنید، رمز ثبت را وارد کنید و دکمهٔ «ثبت آی‌پی من» را بزنید.",

	CardTraffic:    "مصرف ترافیک (Traffic Usage)",
	LabelRemaining: "حجم باقی‌مانده:",
	LabelAutoRenew: "بازنشانی خودکار حجم",
	PillQuotaSpent: "حجم مصرفی این دوره به پایان رسیده است",
	WordRemaining:  "باقی‌مانده",
	Unlimited:      "نامحدود (Unlimited)",
	LifetimeLabel:  "نامحدود (Lifetime)",
	CycleDaily:     "روزانه",
	CycleWeekly:    "هفتگی",
	CycleMonthly:   "ماهانه",

	CardCountdown: "زمان باقی‌ماندهٔ اشتراک",
	UnitDays:      "روز (Days)",
	UnitHours:     "ساعت (Hours)",
	UnitMins:      "دقیقه (Mins)",
	LabelEndDate:  "تاریخ پایان:",

	CardPolicies: "بازی‌های فعال روی این اشتراک:",
	PolicyAll:    "همهٔ بازی‌های فعال سرور",
	PolicyNone:   "هیچ بازی‌ای فعال نیست",

	CardEndpoints:     "آدرس‌های اختصاصی سرور DNS شما",
	HintTapCopy:       "روی هر آدرس بزنید تا کپی شود",
	CopiedPrimary:     "Primary DNS کپی شد!",
	SingleDNSNote:     "این اشتراک فقط یک آدرس DNS دارد. در همهٔ دستگاه‌ها و شبکه‌ها (روتر، گوشی، کنسول و برنامهٔ DNS Changer) فقط Primary/DNS 1 را وارد کنید و خانهٔ دوم (Secondary/DNS 2) را همیشه خالی بگذارید؛ Primary را در خانهٔ دوم تکرار نکنید و DNS عمومی یا آدرس دیگری نگذارید. اگر برنامه یا روتر خانهٔ دوم را خودکار با همان آدرس یا DNS عمومی پر کرده است، آن را پاک کنید.",
	SingleDNSShort:    "Secondary: خالی بگذارید (تک‌آدرس)",
	EndpointsNotReady: "آدرس DNS هنوز آماده نیست؛ کمی بعد دوباره سر بزنید یا به فروشنده پیام بدهید.",

	CardGuide: "راهنمای تنظیم، قدم‌به‌قدم",
	GuideSteps: []string{
		"۱. اول رمز ثبت (Registration Secret) را در همین صفحه وارد کن و دکمهٔ «ثبت آی‌پی من» را بزن؛ هر وقت اینترنتت عوض شد دوباره با همان رمز ثبتش کن. بعد از ثبت تا یک دقیقه صبر کن تا روی نود اعمال شود، بعد وصل شو.",
		"۲. آدرس DNS بالای صفحه را کپی کن.",
		"۳. در تنظیمات اینترنت دستگاهت، DNS را دستی کن و آدرس کپی‌شده را وارد کن (راهنمای هر دستگاه پایین است).",
		"۴. ذخیره کن و یک بار اینترنت یا دستگاه را ری‌استارت کن.",
		"۵. بازی را تست کن. اگر وصل نشد، IP ثبت‌شده و DNS را چک کن و به پشتیبانی پیام بده.",
	},
	GuideNotes: []string{
		"این VPN نیست؛ فقط DNS دستگاهت عوض می‌شود و برنامه‌ای نصب نمی‌کنی.",
		"دانلود سنگین و استریم ممکن است از حجم اشتراکت کم کند؛ برای دانلود بزرگ DNS را موقتاً خودکار کن.",
		"برای برگشت به حالت عادی، در همان تنظیمات DNS را روی «خودکار» بگذار.",
	},
	GuideArrowNote: "دستگاهت را باز کن و قدم‌ها را انجام بده",
	GuideTabsAria:  "راهنمای دستگاه‌ها",
	TabPs:          "PlayStation (PS4/PS5)",
	TabXbox:        "Xbox (Series / One)",
	TabSwitch:      "Nintendo Switch",
	TabWindows:     "Windows 10 / 11",
	TabApple:       "iOS و macOS",
	TabAndroid:     "Android",
	TabRouter:      "مودم و روتر",
	TabHelp:        "وصل نمی‌شود؟ این‌ها را چک کن",
	HelpSteps: []string{
		"همین صفحه را دوباره باز کن، رمز ثبت را وارد کن و IP را ثبت کن؛ اگر اینترنت یا مودمت عوض شده باشد، IP قبلی دیگر کار نمی‌کند.",
		"در تنظیمات دستگاه چک کن DNS روی «دستی» باشد و آدرس بالای همین صفحه دقیق وارد شده باشد.",
		"تاریخ پایان و حجم باقی‌ماندهٔ اشتراک را بالای همین صفحه چک کن.",
		"یک بار دستگاه یا مودم را ری‌استارت کن و دوباره تست کن.",
		"اگر باز هم وصل نشد، به پشتیبانی پیام بده و بگو کدام قدم را انجام داده‌ای.",
	},

	PsTitle: "تنظیم DNS روی PlayStation",
	PsSteps: []string{
		"از منوی Settings کنسول وارد بخش Network شوید.",
		"گزینهٔ Set Up Internet Connection را بزنید و نوع اتصال خود (Wi-Fi یا LAN) را انتخاب کنید.",
		"حالت Custom را انتخاب کنید تا تنظیمات دستی باز شود.",
		"مقدار IP Address را روی Automatic و DHCP Host Name را روی Do Not Specify بگذارید.",
		"در DNS Settings گزینهٔ Manual را انتخاب کنید و فقط Primary زیر را وارد کنید و خانهٔ دوم (Secondary) را همیشه خالی بگذارید؛ Primary را در خانهٔ دوم تکرار نکنید.",
		"MTU را روی Automatic و Proxy Server را روی Do Not Use بگذارید و در پایان Test Internet Connection را بزنید.",
		"اگر NAT Type 3 دیدی، یعنی روتر/اینترنتت سخت‌گیر است (مثل هات‌اسپات گوشی) و DNS نوع NAT را عوض نمی‌کند؛ UPnP روتر را روشن کن، با کابل تست کن و اگر باز هم Type 3 ماند به پشتیبانی بگو.",
	},
	XboxTitle: "تنظیم DNS روی Xbox",
	XboxSteps: []string{
		"دکمهٔ Xbox را بزنید و وارد Settings شوید.",
		"مسیر General ➔ Network settings ➔ Advanced settings را باز کنید.",
		"گزینهٔ DNS settings را انتخاب کرده و روی Manual بگذارید.",
		"فقط Primary زیر را وارد کنید و خانهٔ دوم (Secondary) را همیشه خالی بگذارید؛ Primary را در خانهٔ دوم تکرار نکنید و ذخیره کنید.",
	},
	SwitchTitle: "تنظیم DNS روی Nintendo Switch",
	SwitchSteps: []string{
		"مسیر System Settings ➔ Internet ➔ Internet Settings را باز کنید.",
		"شبکهٔ وای‌فای متصل را انتخاب کنید و Change Settings را بزنید.",
		"مقدار DNS Settings را روی Manual بگذارید و فقط Primary زیر را وارد کنید و خانهٔ دوم (Secondary) را همیشه خالی بگذارید؛ Primary را در خانهٔ دوم تکرار نکنید.",
	},
	WinTitle: "تنظیم DNS روی ویندوز ۱۰ و ۱۱",
	WinSteps: []string{
		"وارد Settings ➔ Network & Internet شوید.",
		"روی کانکشن فعال (Wi-Fi یا Ethernet) بزنید و در بخش DNS server assignment دکمهٔ Edit را انتخاب کنید.",
		"حالت را از Automatic به Manual تغییر دهید و کلید IPv4 را روشن کنید.",
		"فقط Primary زیر را وارد کنید و خانهٔ دوم (Secondary) را همیشه خالی بگذارید؛ Primary را در خانهٔ دوم تکرار نکنید و Save را بزنید.",
	},
	RouterTitle: "تنظیم DNS روی مودم و روتر",
	RouterSteps: []string{
		"با مرورگر وارد پنل مودم شوید (معمولاً ۱۹۲.۱۶۸.۱.۱ یا ۱۹۲.۱۶۸.۰.۱).",
		"به بخش شبکهٔ داخلی (LAN/DHCP) مودم بروید — نه فقط WAN، چون DNS بخش WAN در خیلی مودم‌ها DNSای که به دستگاه‌ها داده می‌شود را عوض نمی‌کند — و گزینهٔ DNS را از Automatic به Manual/Static تغییر دهید.",
		"فقط Primary زیر را وارد کنید و خانهٔ دوم (Secondary) را همیشه خالی بگذارید؛ Primary را در خانهٔ دوم تکرار نکنید. خانهٔ دوم خودکارپرشده و DNS IPv6 مودم را هم پاک/خاموش کنید، ذخیره کنید و یک بار مودم را ری‌استارت کنید؛ دستگاه را یک بار از Wi-Fi جدا و وصل کنید تا تنظیم تازه را بگیرد و بعد در همین صفحه IP را دوباره ثبت کنید (ری‌استارت ممکن است IP عمومی را عوض کرده باشد).",
	},
	AppleTitle: "تنظیم DNS روی iOS و macOS",
	ApplePhone: "آیفون و آیپد: مسیر Settings ➔ Wi-Fi ➔ آیکن (i) کنار نام شبکه ➔ Configure DNS ➔ Manual را باز کنید، " +
		"همهٔ آدرس‌های قبلی را با Delete پاک کنید و با Add Server فقط همین یک آدرس را اضافه کنید؛ آدرس دومی اضافه نکنید.",
	AppleMac:        "مک: مسیر System Settings ➔ Network ➔ Details ➔ تب DNS را باز کنید، با دکمهٔ (+) آدرس زیر را اضافه کنید و OK را بزنید.",
	AndroidTitle:    "تنظیم DNS روی اندروید",
	AndroidNoDomain: "برای گوشی شما روش دوم را استفاده کنید.",

	CardPrivateDNS:      "Private DNS اندروید",
	LabelPrivateDNSHost: "نام میزبان Private DNS",
	PrivateDNSReady:     "فعال و آماده",
	PrivateDNSNotReady:  "هنوز آماده نیست",
	CopiedPrivateDNS:    "نام میزبان Private DNS کپی شد!",
	CertStatusValid:     "گواهی معتبر",
	CertStatusExpired:   "گواهی منقضی شده است",
	CertStatusMissing:   "گواهی هنوز صادر نشده است",
	CertStatusNotCover:  "گواهی این نام را پوشش نمی‌دهد",
	CertStatusListener:  "گواهی معتبر است ولی سرویس هنوز بالا نیامده است",
	AndroidMobileTitle:  "دیتای سیم‌کارت (اینترنت همراه)",
	AndroidMobileSteps: []string{
		"وای‌فای را خاموش کن تا گوشی حتماً روی دیتای سیم‌کارت باشد.",
		"مسیر Settings ➔ Network & internet ➔ Private DNS را باز کن (در بعضی گوشی‌ها: Connection & sharing ➔ Private DNS).",
		"گزینهٔ Private DNS provider hostname را انتخاب کن و «نام میزبان Private DNS» بالای همین صفحه را دقیق وارد کن؛ بدون https و بدون پورت.",
		"ذخیره کن، چند ثانیه صبر کن و بعد «تست اتصال DNS» همین صفحه را بزن.",
	},
	AndroidWifiTitle: "وای‌فای",
	AndroidWifiSteps: []string{
		"Private DNS بالا روی وای‌فای هم کار می‌کند و لازم نیست برای هر شبکه جدا تنظیمش کنی.",
		"اگر Private DNS آماده نیست، برای همان شبکهٔ وای‌فای: Settings ➔ Wi-Fi ➔ نگه‌داشتن نام شبکه ➔ Modify network ➔ Advanced، گزینهٔ IP settings را Static کن. ⚠️ مهم: خانه‌های «IP address» و «Gateway» گوشی را اصلاً دست نزن و همان عددهای خودش بماند؛ عدد DNS فقط و فقط در خانهٔ «DNS 1» نوشته می‌شود و «DNS 2» کاملاً خالی می‌ماند. اگر عدد DNS را اشتباهی در IP address یا Gateway بگذاری، اینترنت گوشی کامل قطع می‌شود و علامت تعجب می‌آید. DNS 1 زیر را بنویس؛ DNS 2 را همیشه خالی بگذارید و DNS 1 را در آن تکرار نکنید.",
		"تنظیم DNS وای‌فای فقط روی همان شبکه اثر دارد و با عوض‌کردن شبکه یا روشن‌کردن دیتای سیم‌کارت اعمال نمی‌شود.",
	},
	AndroidChangerNote:  "تفاوت DNS Changer و DNS وای‌فای: برنامهٔ DNS Changer یک VPN محلی روی گوشی می‌سازد و روی دیتا و وای‌فای هر دو اثر می‌گذارد، ولی باتری و سرعت را تحت‌تأثیر می‌گذارد و با VPN واقعی تداخل دارد. DNS وای‌فای فقط تنظیم همان شبکه است، برنامه‌ای اجرا نمی‌کند و روی دیتای سیم‌کارت اثری ندارد. Private DNS خود اندروید بدون برنامه و روی هر دو اینترنت کار می‌کند. در برنامهٔ DNS Changer فقط DNS 1 را همین آدرس بگذارید و DNS 2 را همیشه خالی بگذارید؛ اگر برنامه DNS 2 را خودکار با همان آدرس یا DNS عمومی پر کرده، پاکش کنید.",
	AndroidLeakNote:     "سرور نمی‌تواند گوشی را مجبور کند همهٔ ترافیکش از این DNS بگذرد: اگر VPN روشن باشد، مرورگر DNS امن (DoH) خودش را داشته باشد، یا شبکه IPv6 بدهد، بخشی از درخواست‌ها ممکن است از جای دیگری بروند. تست این صفحه فقط آخرین کوئری دیده‌شده را نشان می‌دهد، نه عبور همهٔ ترافیک.",
	CardDNSTest:         "تست اتصال DNS",
	BtnDNSTest:          "تست دوباره",
	DNSTestSeen:         "آخرین کوئری شما به این سرور رسیده است.",
	DNSTestNotSeen:      "هنوز کوئری‌ای از آی‌پی/حساب شما دیده نشده است. تنظیم DNS را انجام بده، یک سایت یا بازی باز کن و دوباره تست کن.",
	DNSTestLast:         "آخرین کوئری دیده‌شده:",
	DNSTestProtocol:     "پروتکل:",
	DNSTestCurrentIP:    "آی‌پی فعلی شما:",
	DNSTestRegistered:   "ثبت‌شده روی اشتراک",
	DNSTestUnregistered: "روی اشتراک ثبت نشده — اول آی‌پی را ثبت کن",
	DNSTestScope:        "این تست فقط نشان می‌دهد آخرین کوئری به این سرور رسیده یا نه؛ ثابت نمی‌کند همهٔ ترافیک گوشی از این DNS می‌گذرد. VPN، DNS امن مرورگر و IPv6 می‌توانند بخشی از ترافیک را از مسیر دیگری ببرند.",
	DNSTestTransports:   "وضعیت DoT/DoH:",

	MsgCopied: "کپی شد!",
	// Said only when the copy genuinely failed, which over plain http is the common
	// case rather than the edge one: navigator.clipboard does not exist outside a
	// secure context and execCommand can be refused. The instruction is the useful
	// half of the message — the subscriber can still select the text by hand.
	MsgCopyFail: "کپی خودکار ممکن نشد — متن را دستی انتخاب کنید",

	CardRegister:         "ثبت یا به‌روزرسانی آی‌پی",
	LabelSecret:          "رمز ثبت (Registration Secret):",
	PlaceholderSecret:    "رمز ثبت خود را اینجا وارد کنید",
	LabelManualIP:        "IP دستی (اختیاری) — فقط وقتی دستگاه بازی IP دیگری دارد",
	PlaceholderManualIP:  "IP دستی (اختیاری)",
	BtnRegister:          "ثبت آی‌پی من",
	HintSecret:           "رمز ثبت روی کارت تحویل اشتراک (کنار لینک) نوشته شده است؛ اگر آن را ندارید از فروشنده بگیرید. با هر بار ری‌استارت مودم، همین صفحه را باز کنید، رمز را وارد کنید و دکمه را بزنید. اگر آی‌پی عوض شد فقط آی‌پی جدید را ثبت کنید؛ خودکار جای آی‌پی قدیمی می‌نشیند و حذف دستی لازم نیست.",
	HintNoPassword:       "برای ثبت آی‌پی همین دستگاه، دکمهٔ «ثبت آی‌پی من» را بزنید. اگر دستگاه بازی IP دیگری دارد، آن را در فیلد IP دستی وارد کنید. با هر بار ری‌استارت مودم، همین صفحه را باز کنید و دوباره دکمه را بزنید. اگر آی‌پی عوض شد فقط آی‌پی جدید را ثبت کنید؛ خودکار جای آی‌پی قدیمی می‌نشیند و حذف دستی لازم نیست.",
	MsgRegisterOK:        "✅ آی‌پی جدید با موفقیت ثبت شد! تا یک دقیقه صبر کن تا روی نود اعمال شود، بعد با راهنمای DNS Changer / Private DNS همین صفحه وصل شو.",
	MsgRegisterReplaced:  "✅ آی‌پی جدید ثبت شد و جای آی‌پی قدیمی نشست؛ نیازی به حذف دستی نیست. تا یک دقیقه صبر کن تا روی نود اعمال شود، بعد وصل شو.",
	MsgRegisterAlready:   "✅ این آی‌پی از قبل روی اشتراک شما ثبت بود.",
	MsgRegisterFail:      "ثبت آی‌پی انجام نشد؛ اینترنت‌تان را بررسی و دوباره تلاش کنید. اگر باز هم نشد به فروشنده پیام بدهید.",
	MsgSecretEmpty:       "رمز ثبت را وارد کنید؛ رمز روی کارت تحویل اشتراک کنار لینک است و اگر آن را ندارید از فروشنده بگیرید.",
	MsgSecretNotIssued:   "برای اشتراک شما رمز ثبت صادر نشده بود و همین حالا صادر شد؛ آن را از فروشنده بگیرید و دوباره تلاش کنید. آی‌پی هنوز ثبت نشده است.",
	MsgRegisterDenied:    "رمز ثبت اشتباه است یا لینک نامعتبر است.",
	MsgRegisterSuspended: "این اشتراک توسط اپراتور غیرفعال شده است. با پشتیبانی تماس بگیرید.",
	MsgRegisterExpired:   "این اشتراک منقضی شده است. برای تمدید با پشتیبانی تماس بگیرید.",
	MsgRegisterQuota:     "حجم این اشتراک به پایان رسیده است. برای شارژ با پشتیبانی تماس بگیرید.",
	MsgRegisterConflict:  "این آی‌پی قبلاً برای اشتراک دیگری ثبت شده است. با پشتیبانی تماس بگیرید.",
	StatusOverview:       "این صفحه نمای کلی اشتراک شماست؛ آی‌پی شناسایی‌شدهٔ شما در پایین نمایش داده شده است.",
}

// portalEn is what a request has to ask for. The console menu names are the same strings
// as in portalFa on purpose — they are what is printed on the device, not prose.
var portalEn = portalText{
	DocTitle:     "Smart Subscription",
	ErrDocTitle:  "Subscription Error",
	NeutralTitle: "Subscription",
	Subtitle:     "WhitePrivateDns %s • Low-Latency Gaming DNS Engine",
	PillActive:   "ACTIVE",
	PillInactive: "INACTIVE",
	PillExpired:  "EXPIRED",
	ThemeToLight: "Light mode",
	ThemeToDark:  "Dark mode",
	ThemeHint:    "Switch between light and dark",
	LangHint:     "نمایش این صفحه به فارسی",

	StatusRegistered: "Your new IP address has been registered and synced.",
	StatusConfirmed:  "Your IP address is confirmed and the subscription is active.",
	StatusPreview: "This link was opened by a messenger or browser preview, so your IP was not registered. " +
		"To connect, press the “Register my IP” button at the top of this page.",
	ErrExpiredTitle:     "Your subscription has expired",
	ErrExpiredNote:      "Please contact your service provider to continue.",
	ErrUnavailableTitle: "Service unavailable",
	ErrUnavailableNote:  "Please try again later or contact your service provider.",
	LabelProfile:        "Subscription profile:",
	ProfileGaming:       "Gaming",
	ErrInvalidTitle:     "This subscription link is not valid",
	ErrInvalidNote:      "Invalid or unknown subscription token.",
	ErrIPLabel:          "Your detected IP address:",

	CardIdentity: "Subscription details",
	LabelAccount: "Account name:",
	LabelUUID:    "UUID:",
	CopiedUUID:   "UUID copied.",
	BtnCopy:      "Copy",

	CardIPStatus:    "IP status",
	PillBound:       "Registered",
	PillUnbound:     "Not registered",
	LabelDetectedIP: "Detected IP:",
	HintModem: "Your IP changes every time your modem or connection restarts. " +
		"When that happens, open this page again, enter your registration secret and press “Register my IP”.",

	CardTraffic:    "Traffic usage",
	LabelRemaining: "Remaining:",
	LabelAutoRenew: "Quota resets automatically",
	PillQuotaSpent: "The quota for this period is used up",
	WordRemaining:  "remaining",
	Unlimited:      "Unlimited",
	LifetimeLabel:  "Lifetime",
	CycleDaily:     "daily",
	CycleWeekly:    "weekly",
	CycleMonthly:   "monthly",

	CardCountdown: "Time left on this subscription",
	UnitDays:      "Days",
	UnitHours:     "Hours",
	UnitMins:      "Mins",
	LabelEndDate:  "Expires on:",

	CardPolicies: "Games enabled on this subscription:",
	PolicyAll:    "All games enabled on the server",
	PolicyNone:   "No game is enabled",

	CardEndpoints:     "Your dedicated DNS endpoints",
	HintTapCopy:       "tap any address to copy it",
	CopiedPrimary:     "Primary DNS copied.",
	SingleDNSNote:     "This subscription has only one DNS address. On every device and network (router, phone, console and DNS Changer apps) enter only the Primary/DNS 1 and always leave the second field (Secondary/DNS 2) blank; do not repeat the Primary in the second field and do not enter a public DNS or any other address. If an app or router auto-filled the second field with the same address or a public DNS, clear it.",
	SingleDNSShort:    "Secondary: leave blank (single address)",
	EndpointsNotReady: "Your DNS address is not ready yet; check back shortly or message your seller.",

	CardGuide: "Setup guide, step by step",
	GuideSteps: []string{
		"1. Enter your registration secret on this page and press “Register my IP” first; repeat with the same secret whenever your internet changes. After registering, wait up to a minute for it to reach the node, then connect.",
		"2. Copy the DNS address shown above.",
		"3. In your device's internet settings, set DNS to manual and paste the copied address (per-device steps below).",
		"4. Save, then restart your internet or the device once.",
		"5. Test your game. If it does not connect, check the registered IP and DNS, then message support.",
	},
	GuideNotes: []string{
		"This is not a VPN; only your device DNS changes and you install nothing.",
		"Heavy downloads and streaming may use your subscription volume; for big downloads, switch DNS back to automatic temporarily.",
		"To go back to normal, set DNS to Automatic in the same settings.",
	},
	GuideArrowNote: "open your device and follow the steps",
	GuideTabsAria:  "Device setup guides",
	TabPs:          "PlayStation (PS4/PS5)",
	TabXbox:        "Xbox (Series / One)",
	TabSwitch:      "Nintendo Switch",
	TabWindows:     "Windows 10 / 11",
	TabApple:       "iOS & macOS",
	TabAndroid:     "Android",
	TabRouter:      "Modem / router",
	TabHelp:        "Not connecting? Check these",
	HelpSteps: []string{
		"Open this page again, enter your registration secret and register your IP; if your internet or modem changed, the old IP no longer works.",
		"In the device settings, check DNS is set to manual and the address at the top of this page is entered exactly.",
		"Check the expiry date and remaining volume at the top of this page.",
		"Restart the device or modem once and test again.",
		"If it still does not connect, message support and say which steps you already did.",
	},

	PsTitle: "Setting the DNS on a PlayStation",
	PsSteps: []string{
		"Open Settings on the console and go to Network.",
		"Choose Set Up Internet Connection and pick how you connect (Wi-Fi or LAN).",
		"Choose Custom so the manual settings appear.",
		"Leave IP Address on Automatic and DHCP Host Name on Do Not Specify.",
		"Under DNS Settings choose Manual, enter only the Primary below and always leave the second field (Secondary) blank; do not repeat the Primary in the second field.",
		"Leave MTU on Automatic and Proxy Server on Do Not Use, then run Test Internet Connection.",
		"NAT Type 3 means your router/internet is strict (e.g. phone hotspot); DNS cannot change the NAT type. Enable UPnP on the router, test wired, and tell support if it stays Type 3.",
	},
	XboxTitle: "Setting the DNS on an Xbox",
	XboxSteps: []string{
		"Press the Xbox button and open Settings.",
		"Go to General ➔ Network settings ➔ Advanced settings.",
		"Open DNS settings and switch it to Manual.",
		"Enter only the Primary below as the Primary IPv4 DNS and always leave the Secondary IPv4 DNS field blank; do not repeat the Primary in the second field, then save.",
	},
	SwitchTitle: "Setting the DNS on a Nintendo Switch",
	SwitchSteps: []string{
		"Go to System Settings ➔ Internet ➔ Internet Settings.",
		"Select the Wi-Fi network you are on and choose Change Settings.",
		"Set DNS Settings to Manual, enter only the Primary below and always leave the second field (Secondary) blank; do not repeat the Primary in the second field.",
	},
	WinTitle: "Setting the DNS on Windows 10 / 11",
	WinSteps: []string{
		"Open Settings ➔ Network & Internet.",
		"Click the connection you are using (Wi-Fi or Ethernet) and press Edit next to DNS server assignment.",
		"Change Automatic to Manual and turn the IPv4 switch on.",
		"Enter only the Primary below as Preferred DNS and always leave Alternate DNS blank; do not repeat the Primary in the second field, then press Save.",
	},
	RouterTitle: "Setting the DNS on a modem or router",
	RouterSteps: []string{
		"Open your modem's admin page in a browser (usually 192.168.1.1 or 192.168.0.1).",
		"Find the LAN/DHCP section (not only WAN -- on many routers the WAN DNS does not change what devices receive) and change DNS from Automatic to Manual/Static.",
		"Enter only the Primary below and always leave the second field (Secondary) blank — do not repeat the Primary in it (routers reject the duplicate). Clear any auto-filled second field and the router IPv6 DNS too, save and restart the modem once; reconnect the device to Wi-Fi so it picks up the new settings, then register your IP again on this page (a restart can change your public IP).",
	},
	AppleTitle: "Setting the DNS on iOS and macOS",
	ApplePhone: "iPhone and iPad: go to Settings ➔ Wi-Fi ➔ the (i) icon next to your network ➔ Configure DNS ➔ Manual, " +
		"delete the addresses already listed, then use Add Server to add only this one address; do not add a second server.",
	AppleMac:        "Mac: go to System Settings ➔ Network ➔ Details ➔ the DNS tab, add the address below with the (+) button, and press OK.",
	AndroidTitle:    "Setting the DNS on Android",
	AndroidNoDomain: "Use option 2 for your phone.",

	CardPrivateDNS:      "Android Private DNS",
	LabelPrivateDNSHost: "Private DNS hostname",
	PrivateDNSReady:     "Active and ready",
	PrivateDNSNotReady:  "Not ready yet",
	CopiedPrivateDNS:    "Private DNS hostname copied.",
	CertStatusValid:     "Valid certificate",
	CertStatusExpired:   "Certificate expired",
	CertStatusMissing:   "Certificate not issued yet",
	CertStatusNotCover:  "Certificate does not cover this name",
	CertStatusListener:  "Certificate is valid but the service is not up yet",
	AndroidMobileTitle:  "Mobile data (SIM)",
	AndroidMobileSteps: []string{
		"Turn Wi-Fi off so the phone is definitely on mobile data.",
		"Open Settings ➔ Network & internet ➔ Private DNS (on some phones: Connection & sharing ➔ Private DNS).",
		"Choose Private DNS provider hostname and enter the Private DNS hostname at the top of this page exactly — no https, no port.",
		"Save, wait a few seconds, then run the DNS connection test on this page.",
	},
	AndroidWifiTitle: "Wi-Fi",
	AndroidWifiSteps: []string{
		"The Private DNS above also works on Wi-Fi; you do not set it per network.",
		"If Private DNS is not ready, for that Wi-Fi network only: Settings ➔ Wi-Fi ➔ long-press the network ➔ Modify network ➔ Advanced, set IP settings to Static. ⚠️ Important: do NOT touch the phone's “IP address” and “Gateway” fields; leave their own values exactly as shown. The DNS number goes ONLY in “DNS 1” and “DNS 2” stays completely blank. Putting the DNS number in IP address or Gateway cuts the phone's internet completely (exclamation mark). Enter DNS 1 below and always leave DNS 2 blank; do not repeat DNS 1 in DNS 2.",
		"Wi-Fi DNS settings affect only that network and do not apply to mobile data or another network.",
	},
	AndroidChangerNote:  "DNS Changer vs Wi-Fi DNS: a DNS Changer app creates a local VPN on the phone and affects both mobile data and Wi-Fi, but costs battery/speed and conflicts with a real VPN. Wi-Fi DNS is only that network's setting, runs no app, and does nothing on mobile data. Android's own Private DNS needs no app and works on both. In a DNS Changer app set only DNS 1 to this address and always leave DNS 2 blank; if the app auto-filled DNS 2 with the same address or a public DNS, clear it.",
	AndroidLeakNote:     "The server cannot force the phone to send all traffic through this DNS: an active VPN, the browser's own secure DNS (DoH), or IPv6 on the network can send some requests elsewhere. This test only shows the last query seen, not that all traffic passes here.",
	CardDNSTest:         "DNS connection test",
	BtnDNSTest:          "Test again",
	DNSTestSeen:         "Your last query reached this server.",
	DNSTestNotSeen:      "No query from your IP/account has been seen yet. Set up DNS, open a site or game, then test again.",
	DNSTestLast:         "Last query seen:",
	DNSTestProtocol:     "Protocol:",
	DNSTestCurrentIP:    "Your current IP:",
	DNSTestRegistered:   "registered on the subscription",
	DNSTestUnregistered: "not registered — register your IP first",
	DNSTestScope:        "This test only shows whether the last query reached this server; it does not prove all phone traffic uses this DNS. A VPN, browser secure DNS and IPv6 can route some traffic elsewhere.",
	DNSTestTransports:   "DoT/DoH status:",

	MsgCopied:   "Copied.",
	MsgCopyFail: "Could not copy automatically — please select the text by hand.",

	CardRegister:         "Register or update your IP",
	LabelSecret:          "Registration secret:",
	PlaceholderSecret:    "Paste your registration secret here",
	LabelManualIP:        "Manual IP (optional) — only when the gaming device has a different IP",
	PlaceholderManualIP:  "Manual IP (optional)",
	BtnRegister:          "Register my IP",
	HintSecret:           "The registration secret is on your delivery card, next to the link; if you do not have it, ask your seller. After a modem reset, open this page, paste the secret, and press the button. If your IP changed, just register the new one; it replaces the old IP automatically and no manual delete is needed.",
	HintNoPassword:       "Press “Register my IP” to register this device’s IP. If the gaming device has a different IP, enter it in the manual IP field. After a modem reset, open this page again and press the button. If your IP changed, just register the new one; it replaces the old IP automatically and no manual delete is needed.",
	MsgRegisterOK:        "✅ Your new IP address was registered! Wait up to a minute for it to reach the node, then connect with the DNS Changer / Private DNS guide on this page.",
	MsgRegisterReplaced:  "✅ Your new IP is registered and replaced the old one; no manual delete is needed. Wait up to a minute for it to reach the node, then connect.",
	MsgRegisterAlready:   "✅ This IP was already registered on your subscription.",
	MsgRegisterFail:      "Registration did not go through; check your connection and try again. If it still fails, message your seller.",
	MsgSecretEmpty:       "Enter your registration secret; it is on the delivery card next to the link. If you do not have it, ask your seller for it.",
	MsgSecretNotIssued:   "No registration secret had been issued for your subscription; one has just been issued. Ask your seller for it and try again. Your IP is not registered yet.",
	MsgRegisterDenied:    "Wrong registration secret, or an invalid link.",
	MsgRegisterSuspended: "This subscription has been suspended by the operator. Please contact support.",
	MsgRegisterExpired:   "This subscription has expired. Please contact support to renew it.",
	MsgRegisterQuota:     "This subscription's traffic allowance is used up. Please contact support to top it up.",
	MsgRegisterConflict:  "This IP address is already registered to a different subscription. Please contact support.",
	StatusOverview:       "This is your subscription overview; the address this device was seen from is shown below.",
}

// portalBundle resolves a language code to its strings. Anything unrecognised is Persian,
// which is the same rule as the negotiation below and keeps a corrupted cookie from
// rendering a page with no words on it.
func portalBundle(lang string) portalText {
	return portalBundleFor(lang, false)
}

// portalBundleFor is portalBundle with the master opt-in
// "register IP without password" applied: the guide, help and
// modem hints stop asking for a registration secret, and the
// register-card hint (HintNoPassword) is what the template
// renders instead of HintSecret. The secret label/placeholder
// fields stay in the bundle for the password mode; the template
// does not render them at all in no-password mode.
func portalBundleFor(lang string, noPassword bool) portalText {
	t := portalFa
	if lang == portalLangEn {
		t = portalEn
	}
	if !noPassword {
		return t
	}
	if lang == portalLangEn {
		t.HintModem = "Your IP changes every time your modem or connection restarts. " +
			"When that happens, open this page again and press “Register my IP”."
		t.GuideSteps = append([]string(nil), t.GuideSteps...)
		t.GuideSteps[0] = "1. Press “Register my IP” on this page first; repeat whenever your internet changes. After registering, wait up to a minute for it to reach the node, then connect."
		t.HelpSteps = append([]string(nil), t.HelpSteps...)
		t.HelpSteps[0] = "Open this page again and register your IP; if your internet or modem changed, the old IP no longer works."
		t.MsgRegisterDenied = "This subscription link is not valid."
	} else {
		t.HintModem = "هر بار که مودم یا اینترنت شما قطع و وصل شود، آی‌پی عوض می‌شود. " +
			"در آن صورت کافی است همین صفحه را باز کنید و دکمهٔ «ثبت آی‌پی من» را بزنید."
		t.GuideSteps = append([]string(nil), t.GuideSteps...)
		t.GuideSteps[0] = "۱. اول دکمهٔ «ثبت آی‌پی من» را در همین صفحه بزن؛ هر وقت اینترنتت عوض شد دوباره ثبتش کن. بعد از ثبت تا یک دقیقه صبر کن تا روی نود اعمال شود، بعد وصل شو."
		t.HelpSteps = append([]string(nil), t.HelpSteps...)
		t.HelpSteps[0] = "همین صفحه را دوباره باز کن و IP را ثبت کن؛ اگر اینترنت یا مودمت عوض شده باشد، IP قبلی دیگر کار نمی‌کند."
		t.MsgRegisterDenied = "لینک اشتراک معتبر نیست."
	}
	return t
}

// portalStatus is what the handler worked out actually happened, kept as a value rather
// than a sentence so the handler never touches a translated string. Two of the five render
// the error card instead of the portal.
type portalStatus int

const (
	portalStatusRegistered portalStatus = iota // a new address was bound
	portalStatusConfirmed                      // the address was already the bound one
	portalStatusPreview                        // an unfurler opened the link; nothing was bound
	portalStatusExpired                        // the subscription is over
	portalStatusInvalid                        // no such token
	// portalStatusOverview is the read-only portal (Phase B): the page rendered
	// without any binding having happened, which is now the normal case for
	// every visit to /sub/<token>.
	portalStatusOverview
	// portalStatusUnavailable is the generic service-unavailable page:
	// no reason is disclosed to the subscriber.
	portalStatusUnavailable
)

// ok reports whether this status renders the portal. The preview counts: the record was
// read, everything on the page is real, and only the binding did not happen.
func (s portalStatus) ok() bool {
	return s == portalStatusRegistered || s == portalStatusConfirmed || s == portalStatusPreview || s == portalStatusOverview
}

// warn reports whether the status line should be marked as a caveat rather than a success.
// It selects between two literal icon branches in the template, because a class attribute
// on this page may not contain a template action.
func (s portalStatus) warn() bool { return s == portalStatusPreview }

// httpStatus is the HTTP status the page carries. An unknown token answered
// 200 for its whole life — a friendly error page wearing a success code —
// which reads as "resource exists" to every prober, prefetcher and cache, and
// is what the T3MP3ST external-attacker pass flagged. The body stays the
// friendly error card; only the status tells the truth now: 404 for a token
// that does not exist, 410 for a plan that is over.
func (s portalStatus) httpStatus() int {
	switch s {
	case portalStatusExpired:
		return http.StatusGone
	case portalStatusInvalid:
		return http.StatusNotFound
	case portalStatusUnavailable:
		return http.StatusServiceUnavailable
	default:
		return http.StatusOK
	}
}

// line is the sentence under the topbar. It used to be computed in the handler and then
// dropped on the floor — the template rendered a fixed heading and never read it — so the
// difference between "your new address is registered" and "your address was already the
// registered one" reached nobody.
func (s portalStatus) line(t portalText) string {
	switch s {
	case portalStatusConfirmed:
		return t.StatusConfirmed
	case portalStatusPreview:
		return t.StatusPreview
	case portalStatusOverview:
		return t.StatusOverview
	default:
		return t.StatusRegistered
	}
}

// errText is the headline and the second line of the error card.
func (s portalStatus) errText(t portalText) (title, note string) {
	if s == portalStatusExpired {
		return t.ErrExpiredTitle, t.ErrExpiredNote
	}
	if s == portalStatusUnavailable {
		return t.ErrUnavailableTitle, t.ErrUnavailableNote
	}
	return t.ErrInvalidTitle, t.ErrInvalidNote
}

// portalDir is the writing direction that goes with a language. It ends up on <html>,
// where it drives both the layout and the arrow keys in js/portal.js.
func portalDir(lang string) string {
	if lang == portalLangEn {
		return "ltr"
	}
	return "rtl"
}

// portalPref reads one preference in the order query → cookie → default, and stores the
// query form so the choice survives the next visit. A link, not a form: the query param
// is what makes both toggles work with JavaScript disabled, which the error page needs
// because it has no script at all.
func portalPref(w http.ResponseWriter, r *http.Request, param, cookie string, valid func(string) bool, def string) string {
	if v := r.URL.Query().Get(param); valid(v) {
		http.SetCookie(w, &http.Cookie{
			Name:     cookie,
			Value:    v,
			Path:     "/",
			MaxAge:   portalPrefMaxAge,
			SameSite: http.SameSiteLaxMode,
			Secure:   r.TLS != nil,
		})
		return v
	}
	if c, err := r.Cookie(cookie); err == nil && valid(c.Value) {
		return c.Value
	}
	return def
}

// negotiatePortalLang picks the page language: ?lang= wins, then the stored choice, then
// the browser's own preference, then Persian.
// negotiatePortalLang: explicit choice (query/cookie) wins; otherwise
// the panel's configured language, which defaults to English.
func negotiatePortalLang(w http.ResponseWriter, r *http.Request, panelDefault string) string {
	isLang := func(v string) bool { return v == portalLangFa || v == portalLangEn }
	if lang := portalPref(w, r, "lang", portalLangCookie, isLang, ""); lang != "" {
		return lang
	}
	if panelDefault == portalLangFa {
		return portalLangFa
	}
	return portalLangEn
}

// negotiatePortalTheme picks the palette: ?theme= wins, then the stored choice, then dark.
//
// There is deliberately no third "auto" state that follows prefers-color-scheme. Honouring
// the OS would mean a second copy of all 25 colour tokens inside a media query — the same
// palette written twice, with nothing keeping the two in step — and it would make the
// toggle's own label unanswerable: with no script on the error page, the server cannot know
// which way "auto" resolved, so a link saying "Light mode" would sometimes point at the
// palette already on screen. Two states, both explicit, both always correctly labelled.
func negotiatePortalTheme(w http.ResponseWriter, r *http.Request) string {
	isTheme := func(v string) bool { return v == portalThemeDark || v == portalThemeLight }
	return portalPref(w, r, "theme", portalThemeCookie, isTheme, portalThemeDark)
}

// prefersEnglishOverPersian reads Accept-Language and reports whether English outranks
// Persian in it. Quality values are parsed rather than assumed from order, because
// "en;q=0.5, fa;q=0.9" and "fa;q=0.5, en;q=0.9" are listed the same way round and mean
// opposite things. A header naming neither language, or ranking them equally, leaves the
// Persian default in place.
func prefersEnglishOverPersian(header string) bool {
	faQ, enQ := -1.0, -1.0
	for part := range strings.SplitSeq(header, ",") {
		tag, params, hasParams := strings.Cut(part, ";")
		q := 1.0
		if hasParams {
			trimmed := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(params)), "q=")
			if v, err := strconv.ParseFloat(trimmed, 64); err == nil {
				q = v
			}
		}
		primary, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(tag)), "-")
		switch primary {
		case portalLangFa:
			faQ = max(faQ, q)
		case portalLangEn:
			enQ = max(enQ, q)
		}
	}
	return enQ > faQ
}
