package service

import (
	"fmt"
	"regexp"
	"strings"
	"time"

	"whiteprivatedns/internal/core/matcher"
	"whiteprivatedns/internal/database"
)

// Sales-bot plan catalogue: the prices the customer's Telegram sales bot
// sells. The bot runs inside this binary (webhook + internal scheduler in
// internal/web, no separate process or cron); the panel settings and the
// bot read/write the same stored catalogue (setting "sales_bot", plans +
// updated_at), so editing a price in either place syncs to the other. The
// REST contract below remains for external integrations:
//
//	GET  /api/v1/sales-bot/status   availability, allowed_plans,
//	                                expiry reminder, catalogue
//	GET  /api/v1/sales-bot/plans    catalogue (plans + updated_at)
//	PUT  /api/v1/sales-bot/plans    replace catalogue (bot-side edits)
//	POST /api/v1/sales-bot/clients  {plan_id,name,ip,note} -> subscriber
//
// All under the hidden admin namespace with the panel API key
// (X-API-Key), like the rest of /api/v1.

const SalesBotSettingKey = "sales_bot"

// SalesPlan is one sellable offer.
type SalesPlan struct {
	ID           string  `json:"id"`
	Name         string  `json:"name"`
	LabelFA      string  `json:"label_fa,omitempty"`
	LabelEN      string  `json:"label_en,omitempty"`
	ProfilePlan  string  `json:"profile_plan"` // gaming only (legacy social/combined migrate to gaming on load)
	Days         int     `json:"days"`         // extra days; 0+0 months = lifetime
	Months       int     `json:"duration_months,omitempty"`
	TrafficGB    float64 `json:"traffic_gb"` // 0 = unlimited
	TrafficReset string  `json:"quota_reset_cycle,omitempty"`
	// Round 81 (host parity): device cap, stock cap and
	// category existed only in the host panel; a Go plan
	// always delivered 1 device, could oversell, and silently
	// dropped these fields on catalogue replace.
	MaxClients int    `json:"max_clients,omitempty"` // 0 = legacy default 1; cap 16 master / 5 reseller at delivery
	StockLimit int    `json:"stock_limit,omitempty"` // 0 = unlimited
	Category   string `json:"category,omitempty"`
	Price      int64  `json:"price"` // as the operator prices (e.g. تومان)
	Currency     string  `json:"currency,omitempty"`
	Enabled      bool    `json:"enabled"`
}

// SalesBotCatalog is the stored catalogue plus its sync stamp.
type SalesBotCatalog struct {
	Plans     []SalesPlan `json:"plans"`
	UpdatedAt int64       `json:"updated_at,omitempty"`
}

// migrateSalesPlans rewrites legacy social/combined profile_plan
// values to gaming in place (stored catalogue migration). Unknown
// values are left as-is so validation/display can still reject them.
func migrateSalesPlans(plans []SalesPlan) {
	for i := range plans {
		if n := matcher.NormalizePlan(plans[i].ProfilePlan); n != "" {
			plans[i].ProfilePlan = n
		}
	}
}

// LoadSalesPlans reads the catalogue from the sales_bot setting,
// migrating legacy social/combined plans to gaming.
func LoadSalesPlans(db *database.DB) SalesBotCatalog {
	var stored struct {
		Plans     []SalesPlan `json:"plans"`
		UpdatedAt int64       `json:"plans_updated_at"`
	}
	if db != nil {
		_ = db.GetSetting(SalesBotSettingKey, &stored)
	}
	if stored.Plans == nil {
		stored.Plans = []SalesPlan{}
	}
	migrateSalesPlans(stored.Plans)
	return SalesBotCatalog{Plans: stored.Plans, UpdatedAt: stored.UpdatedAt}
}

var salesPlanIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,40}$`)

// ValidateSalesPlans checks a catalogue the panel or bot wants to save.
// Gaming-only: a fresh social/combined profile_plan is rejected (stored
// catalogues migrate to gaming on load instead). Round 78: allowed
// nil means unrestricted (legacy/master); a non-nil allowed list is
// normalised the same way and restricts profile_plan — an explicit
// [] (or a list with no known plan) allows NO plan, so saving any
// catalogue entry is refused instead of silently unrestricted.
func ValidateSalesPlans(plans []SalesPlan, allowed []string) ([]SalesPlan, error) {
	if len(plans) > 100 {
		return nil, fmt.Errorf("at most 100 sales plans")
	}
	unrestricted := allowed == nil
	if !unrestricted {
		allowed = matcher.NormalizePlans(allowed)
	}
	out := make([]SalesPlan, 0, len(plans))
	seen := map[string]bool{}
	for i, p := range plans {
		p.ID = strings.TrimSpace(p.ID)
		p.Name = strings.TrimSpace(p.Name)
		if strings.EqualFold(strings.TrimSpace(p.ProfilePlan), matcher.PlanGaming) {
			p.ProfilePlan = matcher.PlanGaming
		} else {
			// Fresh social/combined (or unknown) plans are not created.
			p.ProfilePlan = ""
		}
		p.Currency = strings.TrimSpace(p.Currency)
		if p.ID == "" {
			p.ID = fmt.Sprintf("plan-%d", i+1)
		}
		if seen[p.ID] {
			return nil, fmt.Errorf("duplicate sales plan id %q", p.ID)
		}
		seen[p.ID] = true
		if p.Name == "" {
			return nil, fmt.Errorf("sales plan %q needs a name", p.ID)
		}
		if p.ProfilePlan == "" {
			return nil, fmt.Errorf("sales plan %q profile_plan must be gaming", p.ID)
		}
		if !unrestricted {
			ok := false
			for _, a := range allowed {
				if a == p.ProfilePlan {
					ok = true
				}
			}
			if !ok {
				return nil, fmt.Errorf("%w: sales plan %q uses %q", ErrProfileNotAllowed, p.ID, p.ProfilePlan)
			}
		}
		if p.Days < 0 || p.Days > 3650 || p.Months < 0 || p.Months > 120 || p.TrafficGB < 0 || p.TrafficGB > 1000000000 || p.Price < 0 || p.Price > 1000000000000 {
			return nil, fmt.Errorf("sales plan %q days/traffic/price out of range", p.ID)
		}
		if p.MaxClients < 0 || p.MaxClients > 16 || p.StockLimit < 0 || p.StockLimit > 1000000 {
			return nil, fmt.Errorf("sales plan %q max_clients/stock_limit out of range", p.ID)
		}
		p.Category = strings.TrimSpace(p.Category)
		if p.Category == "عمده" {
			p.Category = "گیمینگ"
		}
		if len([]rune(p.Category)) > 40 {
			return nil, fmt.Errorf("sales plan %q category is too long", p.ID)
		}
		if p.Enabled && p.Price <= 0 {
			return nil, fmt.Errorf("enabled sales plan %q needs a positive price", p.ID)
		}
		if !salesPlanIDRe.MatchString(p.ID) {
			// The id rides in Telegram callback_data ("renewplan:<id>",
			// 64-byte limit) and in order notes; spaces/colons/very
			// long ids break the buy buttons outright.
			return nil, fmt.Errorf("sales plan id %q must be 1-40 chars of letters, digits, - or _", p.ID)
		}
		if _, ok := NormalizeTrafficCycle(p.TrafficReset); !ok {
			// An unknown cycle used to save fine and then fail every
			// provisioning at approval time, after the buyer paid.
			return nil, fmt.Errorf("sales plan %q quota_reset_cycle must be daily, weekly, monthly or empty", p.ID)
		}
		p.TrafficReset = strings.ToLower(strings.TrimSpace(p.TrafficReset))
		out = append(out, p)
	}
	return out, nil
}

// SaveSalesPlans replaces the catalogue inside the sales_bot setting,
// preserving the bot connection fields stored beside it.
func SaveSalesPlans(db *database.DB, plans []SalesPlan) (SalesBotCatalog, error) {
	migrateSalesPlans(plans)
	var stored map[string]any
	if err := db.GetSetting(SalesBotSettingKey, &stored); err != nil {
		return SalesBotCatalog{}, err
	}
	if stored == nil {
		stored = map[string]any{}
	}
	now := time.Now().Unix()
	stored["plans"] = plans
	stored["plans_updated_at"] = now
	if err := db.SetSetting(SalesBotSettingKey, stored); err != nil {
		return SalesBotCatalog{}, err
	}
	return SalesBotCatalog{Plans: plans, UpdatedAt: now}, nil
}

// FindSalesPlan returns one enabled plan by id.
func (c SalesBotCatalog) FindSalesPlan(id string) (SalesPlan, bool) {
	for _, p := range c.Plans {
		if p.ID == id && p.Enabled {
			return p, true
		}
	}
	return SalesPlan{}, false
}

// DefaultRenewalContact is shown to the panel customer (and used as the
// sales bot's default support contact) when none is configured.
const DefaultRenewalContact = "@YourSupport"

// SalesBotConfig is everything the in-binary sales bot reads from the
// panel settings: texts, the card-to-card payment card (the only
// payment method; there is no mode/provider/gateway setting), rules,
// trial and the plan catalogue.
// It never contains the bot token or any other secret.
type SalesBotConfig struct {
	Enabled      bool    `json:"enabled"`
	BrandName    string  `json:"brand_name,omitempty"`
	WelcomeFA    string  `json:"welcome_fa,omitempty"`
	WelcomeEN    string  `json:"welcome_en,omitempty"`
	RulesFA      string  `json:"rules_fa,omitempty"`
	RulesEN      string  `json:"rules_en,omitempty"`
	SupportFA    string  `json:"support_fa,omitempty"`
	SupportEN    string  `json:"support_en,omitempty"`
	CardNumber   string  `json:"card_number,omitempty"`
	CardHolder   string  `json:"card_holder,omitempty"`
	TrialEnabled bool    `json:"trial_enabled"`
	TrialDays    int     `json:"trial_days,omitempty"`
	TrialQuotaGB float64 `json:"trial_quota_gb,omitempty"`
	TrialProfile string  `json:"trial_profile,omitempty"`
	// AlertTelegramID is the numeric chat id for alerts/reminders,
	// configured separately from the public renewal contact.
	// Destination overrides only: empty means the connected Telegram
	// manager receives alerts / renewal copies / order approvals.
	AlertTelegramID   string      `json:"alert_telegram_id,omitempty"`
	RenewalTelegramID string      `json:"renewal_telegram_id,omitempty"`
	OrderTelegramID   string      `json:"order_telegram_id,omitempty"`
	RenewalMessageFA  string      `json:"renewal_message_fa,omitempty"`
	RenewalMessageEN  string      `json:"renewal_message_en,omitempty"`
	BroadcastFA       string      `json:"broadcast_fa,omitempty"`
	BroadcastEN       string      `json:"broadcast_en,omitempty"`
	ReplyFA           string      `json:"reply_fa,omitempty"`
	ReplyEN           string      `json:"reply_en,omitempty"`
	RenewalContact    string      `json:"renewal_contact,omitempty"`
	Plans             []SalesPlan `json:"plans,omitempty"`
	PlansUpdatedAt    int64       `json:"plans_updated_at,omitempty"`
}

// Built-in bot texts: the single source the panel form prefills and
// the bot runtime falls back to. Saving an untouched default stores
// "" again (StripSalesBotTextDefaults), so behaviour never changes.
const (
	DefaultWelcomeFA   = "سلام! خوش آمدید 👋\nبرای شروع، یکی از گزینه‌های زیر را انتخاب کنید."
	DefaultWelcomeEN   = "Hello! Welcome 👋\nPick an option below to get started."
	DefaultSupportFA   = "پشتیبانی از همین ربات است."
	DefaultSupportEN   = "Support is through this bot."
	DefaultRenewalFA   = "⏰ <b>یادآوری انقضا</b>\nاشتراک {plan} شما تا {days} روز دیگر منقضی می‌شود ({expiry}). برای جلوگیری از قطعی، همین حالا تمدید کنید."
	DefaultRenewalEN   = "⏰ <b>Expiry reminder</b>\nYour {plan} subscription expires in {days} day(s) ({expiry}). Renew now to avoid interruption."
	DefaultBroadcastFA = "📣 اطلاعیهٔ مدیریت\n\n{message}"
	DefaultBroadcastEN = "📣 Announcement\n\n{message}"
	DefaultReplyFA     = "💬 <b>پاسخ پشتیبانی</b>\n\n{message}"
	DefaultReplyEN     = "💬 <b>Support reply</b>\n\n{message}"
)

const DefaultRulesFA = "📜 <b>قوانین استفاده</b>\n\n" +
	"۱) این اشتراک فقط برای استفادهٔ مجاز و مطابق قوانین کشور محل استفادهٔ شماست؛ مسئولیت نحوهٔ استفاده با خریدار است.\n" +
	"۲) لینک اشتراک شخصی است؛ آن را با هیچ‌کس به اشتراک نگذارید. اشتراک روی یک آی‌پی فعال می‌شود و ثبت آی‌پی از داخل لینک با «رمز ثبت» روی کارت تحویل انجام می‌شود؛ لینک و رمز را با هیچ‌کس به اشتراک نگذارید.\n" +
	"۳) پلن، مدت و حجم همان است که هنگام خرید انتخاب شده است. بعد از اتمام حجم یا انقضا، سرویس تا تمدید قطع می‌شود.\n" +
	"۴) پرداخت با روش‌های فعال فروشنده است؛ کارت‌به‌کارت با تأیید فروشنده و پرداخت آنلاین پس از تأیید پرداخت آنلاین، و تا تأیید پرداخت اشتراکی ساخته یا تمدید نمی‌شود. رسید جعلی یا پرداخت برگشتی باعث قطع اشتراک می‌شود.\n" +
	"۵) برای خرید هیچ نام یا شماره تماسی گرفته نمی‌شود؛ فقط سفارش و رسید پرداخت برای صدور و پشتیبانی نگه داشته می‌شود.\n" +
	"۶) پشتیبانی از همین ربات است. در صورت سوءاستفاده یا اشتراک‌گذاری لینک، اشتراک قطع می‌شود.\n\n" +
	"با زدن دکمهٔ زیر این قوانین را می‌پذیرید."

const DefaultRulesEN = "📜 <b>Terms of use</b>\n\n" +
	"1) This subscription is for lawful use only, under the laws that apply where you use it. Buying it does not make any unlawful activity lawful; how you use it is entirely your responsibility.\n" +
	"2) Your subscription link is personal; never share it. The subscription binds to one IP, registered from inside the link with the registration secret on the delivery card; never share the link or the secret.\n" +
	"3) Plan, duration and volume are exactly what was selected at purchase. When volume runs out or it expires, service stops until renewal.\n" +
	"4) Payment uses the seller-enabled methods; card-to-card needs seller confirmation and online payment needs payment confirmation, and nothing is created or renewed before payment is confirmed. Fake receipts or chargebacks void the subscription.\n" +
	"5) Buying asks for no name or phone number; only your order and payment receipt are kept, for issuing and support.\n" +
	"6) Support is through this bot. Abuse or link sharing cuts the subscription.\n\n" +
	"Tap the button below to accept these rules."

// SalesBotTextDefaults maps form keys to the built-in texts (reset).
func SalesBotTextDefaults() map[string]string {
	return map[string]string{
		"welcome_fa": DefaultWelcomeFA, "welcome_en": DefaultWelcomeEN,
		"rules_fa": DefaultRulesFA, "rules_en": DefaultRulesEN,
		"support_fa": DefaultSupportFA, "support_en": DefaultSupportEN,
		"renewal_message_fa": DefaultRenewalFA,
		"renewal_message_en": DefaultRenewalEN,
		"broadcast_fa":       DefaultBroadcastFA,
		"broadcast_en":       DefaultBroadcastEN,
		"reply_fa":           DefaultReplyFA, "reply_en": DefaultReplyEN,
	}
}

func fillDefault(dst *string, def string) {
	if strings.TrimSpace(*dst) == "" {
		*dst = def
	}
}

// StripSalesBotTextDefaults turns submitted defaults back into ""
// (no stored override) before persisting a config from the panel.
func StripSalesBotTextDefaults(cfg *SalesBotConfig) {
	pairs := []struct {
		dst *string
		def string
	}{
		{&cfg.WelcomeFA, DefaultWelcomeFA}, {&cfg.WelcomeEN, DefaultWelcomeEN},
		{&cfg.RulesFA, DefaultRulesFA}, {&cfg.RulesEN, DefaultRulesEN},
		{&cfg.SupportFA, DefaultSupportFA}, {&cfg.SupportEN, DefaultSupportEN},
		{&cfg.RenewalMessageFA, DefaultRenewalFA},
		{&cfg.RenewalMessageEN, DefaultRenewalEN},
		{&cfg.BroadcastFA, DefaultBroadcastFA},
		{&cfg.BroadcastEN, DefaultBroadcastEN},
		{&cfg.ReplyFA, DefaultReplyFA}, {&cfg.ReplyEN, DefaultReplyEN},
	}
	for _, pair := range pairs {
		if strings.TrimSpace(*pair.dst) == strings.TrimSpace(pair.def) {
			*pair.dst = ""
		}
	}
	// Legacy prefilled support text ("پشتیبانی: @contact") is the
	// default too, not a custom override.
	contact := strings.TrimSpace(cfg.RenewalContact)
	if contact == "" {
		contact = DefaultRenewalContact
	}
	if strings.TrimSpace(cfg.SupportFA) == "پشتیبانی: "+contact {
		cfg.SupportFA = ""
	}
	if strings.TrimSpace(cfg.SupportEN) == "Support: "+contact {
		cfg.SupportEN = ""
	}
}

// LoadSalesBotConfig reads the syncable config (no secrets) with the
// effective bot texts filled in: custom override or built-in default,
// exactly what the panel form shows inside each box.
func LoadSalesBotConfig(db *database.DB) SalesBotConfig {
	var cfg SalesBotConfig
	if db != nil {
		_ = db.GetSetting(SalesBotSettingKey, &cfg)
	}
	return FinalizeSalesBotConfig(cfg)
}

// FinalizeSalesBotConfig fills built-in text defaults. A reseller
// bot scope builds its config from the reseller's own bot record
// (never the master setting) and finalizes it the same way.
func FinalizeSalesBotConfig(cfg SalesBotConfig) SalesBotConfig {
	if cfg.RenewalContact == "" {
		cfg.RenewalContact = DefaultRenewalContact
	}
	fillDefault(&cfg.WelcomeFA, DefaultWelcomeFA)
	fillDefault(&cfg.WelcomeEN, DefaultWelcomeEN)
	fillDefault(&cfg.RulesFA, DefaultRulesFA)
	fillDefault(&cfg.RulesEN, DefaultRulesEN)
	fillDefault(&cfg.SupportFA, DefaultSupportFA)
	fillDefault(&cfg.SupportEN, DefaultSupportEN)
	fillDefault(&cfg.RenewalMessageFA, DefaultRenewalFA)
	fillDefault(&cfg.RenewalMessageEN, DefaultRenewalEN)
	fillDefault(&cfg.BroadcastFA, DefaultBroadcastFA)
	fillDefault(&cfg.BroadcastEN, DefaultBroadcastEN)
	fillDefault(&cfg.ReplyFA, DefaultReplyFA)
	fillDefault(&cfg.ReplyEN, DefaultReplyEN)
	if cfg.Plans == nil {
		cfg.Plans = []SalesPlan{}
	}
	migrateSalesPlans(cfg.Plans)
	// Legacy trial profile migrates to gaming; empty/unknown defaults
	// to gaming too, so the bot only ever offers a gaming trial.
	cfg.TrialProfile = matcher.PlanGaming
	return cfg
}

// EffectiveMaxClients resolves a plan's device cap for an owner:
// legacy 0 means 1, master plans cap at 16 and a reseller scope
// at 5 (host parity, round 81).
func (p SalesPlan) EffectiveMaxClients(resellerScope bool) int {
	n := p.MaxClients
	if n < 1 {
		n = 1
	}
	capN := 16
	if resellerScope {
		capN = 5
	}
	if n > capN {
		n = capN
	}
	return n
}
