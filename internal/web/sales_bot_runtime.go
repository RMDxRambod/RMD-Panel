package web

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"whiteprivatedns/internal/core/matcher"
	"whiteprivatedns/internal/database"
	"whiteprivatedns/internal/service"
)

// The in-binary customer sales bot: the Go successor of
// customer-sales-bot/telegram_bot.py, with the same shop behaviour —
// rules gate before any menu, fa/en, card-to-card payment with a
// receipt (text, photo or file) and admin approval, plus the shop
// layer in sales_shop.go / sales_gateway.go / sales_miniapp.go (buyer
// wallet, discount/gift codes, referral commission, tickets, online
// payment and the Telegram mini app); buying asks for no name, phone
// or any personal information. Subscriptions are created
// or renewed only after approval, trial, linked subscriptions, support
// with /reply, admin orders and /setprice /setcard /setalert /broadcast,
// and 7/3/1-day expiry reminders from the internal scheduler.
//
// State lives in the encrypted settings bucket under sales_bot_state
// (users, rules acceptance + rules version, language, sessions, orders,
// linked subscriptions, support requests, sent reminders, trial claims),
// so it survives restarts and panel updates with no extra files. Prices,
// texts and payment details are the panel's own sales_bot settings: an
// edit in the panel or a /setprice in the bot lands in the same record.
//
// Buyer-facing copy never names the upstream arrangement behind the
// shop: every outgoing message passes sbScrubBuyerText, which strips
// any such reference even from operator-written custom texts. While
// the service is unavailable the bot answers one generic message and
// creates/renews nothing; it never explains why.
//
// Screens are HTML cards (bold titles, <code> copy targets) with glass
// inline buttons; callback navigation edits the same message in place
// whenever Telegram still allows it.

const salesBotUnavailable = "سرویس در حال حاضر در دسترس نیست. / The service is currently unavailable."

const defaultSalesBotRulesFA = service.DefaultRulesFA

const defaultSalesBotRulesEN = service.DefaultRulesEN

var salesBotText = map[string]map[string]string{
	"en": {
		"accept": "✅ I accept the rules", "must_accept": "Please read and accept the rules first.",
		"accepted": "✅ Rules accepted. Welcome!",
		"menu_buy": "🛒 Buy subscription", "menu_trial": "🧪 Free trial", "menu_subs": "📦 My subscriptions",
		"menu_orders": "🧾 My orders", "menu_renew": "♻️ Renew", "menu_link": "🔗 Link subscription",
		"menu_support": "🆘 Support", "menu_rules": "📜 Rules", "menu_lang": "🌐 فارسی", "menu_admin": "👑 Admin", "menu_faq": "❓ FAQ",
		"menu_wallet": "👛 Wallet", "menu_referral": "👥 Invite friends", "menu_miniapp": "📱 Open shop app", "menu_tickets": "🎫 Tickets",
		"back": "⬅️ Back", "cancel": "✖️ Cancel", "main_menu": "🏠 Main menu", "confirm_order": "✅ Confirm & pay", "edit": "✏️ Edit", "private_only": "Please use this bot in a private chat.", "blocked": "⛔ Access is blocked.", "duplicate_order": "⏳ A similar order is already awaiting review.", "receipt_reused": "⚠️ This receipt was already used; send the new payment receipt.", "link_owned": "This subscription is already linked to another account.", "support_media": "📎 Attachment received.",
		"skip": "Skip", "copy_card": "📋 Copy card number", "send_receipt": "🧾 Send receipt",
		"receipt_prompt":     "🧾 <b>Send your payment receipt</b>\nSend it here as a photo or text.",
		"receipt_image_only": "⚠️ The receipt must be a photo (PNG/JPG/WebP image) or text. That file was not accepted; please send the receipt as a photo.",
		"card_missing":       "The payment card is not set up yet; please contact support.", "copy_link": "📋 Copy subscription link",
		"guide":              "📖 Guide & register IP",
		"welcome":            "Hello! Welcome 👋\nPick an option below to get started.",
		"no_plans":           "No plan is on sale right now; please check back soon.",
		"pick_profile":       "🛒 <b>Buy a gaming DNS subscription</b>\nGet set up for online gaming in a few taps: pick a package, pay, and your subscription link is sent right here.",
		"buy_guide":          "📋 <b>How to buy</b>\n1) Pick the package that fits you.\n2) Have a discount code? Enter it at the next step.\n3) Complete the payment; once it is confirmed, your subscription link is sent right here.\n4) Open the link and follow the guide inside it to activate the subscription on your device.",
		"buy_packages":       "💎 <b>Subscription packages</b>",
		"renew_profile_pick": "♻️ <b>Renew subscription</b>\nPick the renewal package that fits you:",
		"pick_variant":       "📦 <b>Choose your package</b>\nDuration, volume and price are shown for every package — tap the one you want:",
		"renew_pick":         "♻️ <b>Renew</b>\nPick the subscription to renew:",
		"from_price":         "from %s", "options": "%d options", "selected": "Selected",
		"desc_gaming": "Gaming subscription for online play — a stable connection with simple setup, no complicated settings.",
		"pay_title":   "💳 <b>Card-to-card payment</b>",
		"amount_due":  "Amount due", "card_number": "Card number", "card_holder": "Holder",
		"order_placed":     "⏳ <b>Order registered</b>\nYour payment is being reviewed. As soon as it is confirmed, your subscription will be sent right here.",
		"order_expired":    "This session expired; please choose again.",
		"cancelled":        "✖️ Cancelled.",
		"price_changed":    "⚠️ The price/terms changed; please review the updated summary.",
		"stale_button":     "This button is outdated; here is the current menu.",
		"plan_unavailable": "That plan is no longer available; please choose again.",
		"help":             "ℹ️ <b>Help</b>\nUse the menu buttons, or:\n/start — main menu\n/mysubs — my subscriptions\n/myorders — my orders\n/wallet — wallet\n/referral — invite friends\n/tickets — tickets\n/support — support\n/rules — rules\n/language — language\n/cancel — cancel",
		"no_orders":        "🧾 You have no orders yet.", "your_orders": "🧾 <b>My orders</b>",
		"no_subs":         "📦 No subscription is linked to your account yet.\nBuy one, take a free trial, or link an existing subscription.",
		"your_subs":       "📦 <b>My subscriptions</b>",
		"support_title":   "🆘 <b>Support</b>",
		"support_ask":     "Write your message in one message; the reply will arrive here.",
		"support_sent":    "✅ Support request #%d sent. The reply will arrive here.",
		"support_default": "Support is through this bot.",
		"support_reply":   "💬 <b>Support reply</b>",
		"summary":         "🧾 <b>Order summary</b>", "plan": "Plan", "profile": "Type", "term": "Duration", "days": "days",
		"lifetime": "lifetime", "volume": "Volume", "unlimited": "unlimited", "price": "Price",
		"receipt":       "Receipt",
		"receipt_photo": "photo attached", "receipt_file": "file attached",
		"free": "Free", "currency": "Toman", "status": "Status", "active": "active", "disabled": "disabled",
		"expired_status": "expired", "quota_done": "volume finished",
		"expiry": "Expiry", "days_left": "%d day(s) left", "used": "Used", "link": "Subscription link",
		"status_pending": "awaiting payment review", "status_approved": "confirmed", "status_awaiting_payment": "awaiting online payment",
		"status_rejected": "rejected", "status_provisioning": "being prepared",
		"sub_ready":                  "🎉 <b>Your subscription is ready!</b>",
		"sub_renewed":                "🎉 <b>Your subscription was renewed!</b>",
		"trial_ready":                "🎉 <b>Your free trial is ready!</b>",
		"open_link_hint":             "Open the link, enter the registration secret above inside it, and register your device IP.",
		"open_link_hint_no_password": "Open the link and press “Register my IP” inside it to register your device IP.",
		"register_secret":            "🔑 IP registration secret (enter it inside the link)",
		"link_title":                 "🔗 <b>Link subscription</b>",
		"link_ask":                   "Send your subscription id and token separated by a space (id token). The message will be deleted.",
		"link_ok":                    "✅ Subscription linked to your account.", "link_bad": "That id/token pair was not found.",
		"trial_title": "🧪 <b>Free trial</b>",
		"trial_info":  "%s · %d day(s) · %s", "trial_start": "🧪 Start free trial",
		"reminder":   "⏰ <b>Expiry reminder</b>\nYour %s subscription expires in %d day(s) (%s). Renew now to avoid interruption.",
		"admin_only": "Admins only.", "trial_used": "⛔ A trial was already issued for this account.",
		"trial_disabled": "Trials are currently disabled.",
		"order_rejected": "❌ <b>Order not confirmed</b>\nIf you already paid, please contact support with your receipt.",
		"order_code":     "Order code", "per_month": "about %s/month",
		"validity_start":          "validity starts when the subscription is created/renewed",
		"resend_receipt":          "🧾 Send a new receipt",
		"resend_prompt":           "🧾 <b>Send the new receipt</b>\nSend it here as a photo or text and the order will be checked again.",
		"receipt_resent":          "✅ <b>New receipt received</b>\nYour order is back in the review queue; the result will be announced here.",
		"resend_limit":            "The new-receipt limit for this order is reached; please contact support.",
		"resend_unavailable":      "This order cannot take a new receipt right now.",
		"reject_reason":           "Reason",
		"faq_title":               "❓ <b>Frequently asked questions</b>",
		"faq_body":                "<b>When does validity start?</b>\nWhen the subscription is created or renewed.\n\n<b>What happens after payment?</b>\nThe receipt is checked and, once confirmed, the subscription link is sent here. Status and order code are under My orders (inside My subscriptions).\n\n<b>My order was rejected. Now what?</b>\nThe reason is in the bot message; use Send a new receipt to have it checked again.\n\n<b>I lost my link.</b>\nGet the same link and registration secret again from My subscriptions.\n\n<b>How does renewal work?</b>\nUse the Renew button on your subscription; a reminder with a renew button also arrives before expiry.",
		"guide_title":             "📖 <b>Guide & register IP</b>",
		"guide_steps":             "1) Open your subscription link.\n2) Inside it, enter your registration secret (on the delivery card, next to the link — also under My subscriptions) and tap the register-IP button, on the device/connection you want to use.\n3) Set the DNS addresses shown there (or below your link) on that device.\nIf your IP changes, just register the new one in the link (or the mini app); it replaces the old IP automatically — there is no delete step.\nIf anything fails, message support.",
		"guide_steps_no_password": "1) Open your subscription link.\n2) Inside it, tap the register-IP button on the device/connection you want to use.\n3) Set the DNS addresses shown there (or below your link) on that device.\nIf your IP changes, just register the new one in the link (or the mini app); it replaces the old IP automatically — there is no delete step.\nIf anything fails, message support.",
		"faq_body_no_password":    "<b>When does validity start?</b>\nWhen the subscription is created or renewed.\n\n<b>What happens after payment?</b>\nThe receipt is checked and, once confirmed, the subscription link is sent here. Status and order code are under My orders (inside My subscriptions).\n\n<b>My order was rejected. Now what?</b>\nThe reason is in the bot message; use Send a new receipt to have it checked again.\n\n<b>I lost my link.</b>\nGet the same link again from My subscriptions.\n\n<b>How does renewal work?</b>\nUse the Renew button on your subscription; a reminder with a renew button also arrives before expiry.",
		"dns":                     "DNS",
	},
	"fa": {
		"accept": "✅ قوانین را می‌پذیرم", "must_accept": "اول قوانین را بخوانید و بپذیرید.",
		"accepted": "✅ قوانین پذیرفته شد. خوش آمدید!",
		"menu_buy": "🛒 خرید اشتراک", "menu_trial": "🧪 تست رایگان", "menu_subs": "📦 اشتراک‌های من",
		"menu_orders": "🧾 سفارش‌های من", "menu_renew": "♻️ تمدید", "menu_link": "🔗 اتصال اشتراک",
		"menu_support": "🆘 پشتیبانی", "menu_rules": "📜 قوانین", "menu_lang": "🌐 English", "menu_admin": "👑 مدیریت", "menu_faq": "❓ سؤالات متداول",
		"menu_wallet": "👛 کیف پول", "menu_referral": "👥 زیرمجموعه‌گیری", "menu_miniapp": "📱 فروشگاه (مینی‌اپ)", "menu_tickets": "🎫 تیکت‌ها",
		"back": "⬅️ برگشت", "cancel": "✖️ لغو", "main_menu": "🏠 منوی اصلی", "confirm_order": "✅ تأیید و پرداخت", "edit": "✏️ ویرایش", "private_only": "لطفاً از ربات در چت خصوصی استفاده کنید.", "blocked": "⛔ دسترسی شما مسدود است.", "duplicate_order": "⏳ سفارش مشابهی در انتظار بررسی است.", "receipt_reused": "⚠️ این رسید قبلاً استفاده شده؛ رسید پرداخت جدید را بفرستید.", "link_owned": "این اشتراک قبلاً به حساب دیگری وصل شده است.", "support_media": "📎 فایل پیوست دریافت شد.",
		"skip": "رد کردن", "copy_card": "📋 کپی شماره کارت", "send_receipt": "🧾 ارسال رسید",
		"receipt_prompt":     "🧾 <b>رسید پرداخت را بفرستید</b>\nرسید را همین‌جا به‌صورت عکس یا متن ارسال کنید.",
		"receipt_image_only": "⚠️ رسید باید عکس (تصویر PNG/JPG/WebP) یا متن باشد. این فایل پذیرفته نشد؛ لطفاً رسید را به‌صورت عکس بفرستید.",
		"card_missing":       "شماره کارت هنوز تنظیم نشده است؛ با پشتیبانی در تماس باشید.", "copy_link": "📋 کپی لینک اشتراک",
		"guide":              "📖 آموزش و ثبت IP",
		"welcome":            "سلام! خوش آمدید 👋\nبرای شروع، یکی از گزینه‌های زیر را انتخاب کنید.",
		"no_plans":           "در حال حاضر پلنی برای فروش فعال نیست؛ کمی بعد دوباره سر بزنید.",
		"pick_profile":       "🛒 <b>خرید اشتراک DNS گیمینگ</b>\nبرای بازی آنلاین، یک اشتراک آماده و بی‌دردسر بگیرید؛ بسته را انتخاب کنید، پرداخت کنید و لینک اشتراک همان‌جا برایتان ارسال می‌شود.",
		"buy_guide":          "📋 <b>ترتیب خرید</b>\n۱) بستهٔ مناسب‌تان را انتخاب کنید.\n۲) اگر کد تخفیف دارید، در مرحلهٔ بعد واردش کنید.\n۳) پرداخت را کامل کنید؛ بعد از تأیید، لینک اشتراک همین‌جا ارسال می‌شود.\n۴) لینک را باز کنید و طبق راهنمای داخل آن، اشتراک را روی دستگاه‌تان فعال کنید.",
		"buy_packages":       "💎 <b>بسته‌های اشتراک</b>",
		"renew_profile_pick": "♻️ <b>تمدید اشتراک</b>\nبستهٔ تمدید مناسب‌تان را انتخاب کنید:",
		"pick_variant":       "📦 <b>بستهٔ اشتراک را انتخاب کنید</b>\nمدت، حجم و قیمت هر بسته مشخص است؛ روی بستهٔ موردنظرتان بزنید:",
		"renew_pick":         "♻️ <b>تمدید</b>\nاشتراک موردنظر برای تمدید را انتخاب کنید:",
		"from_price":         "از %s", "options": "%d گزینه", "selected": "انتخاب شما",
		"desc_gaming": "اشتراک گیمینگ برای بازی آنلاین؛ اتصال پایدار و راه‌اندازی ساده، بدون تنظیمات پیچیده.",
		"pay_title":   "💳 <b>پرداخت کارت‌به‌کارت</b>",
		"amount_due":  "مبلغ قابل پرداخت", "card_number": "شماره کارت", "card_holder": "به نام",
		"order_placed":     "⏳ <b>سفارش ثبت شد</b>\nپرداخت شما در حال بررسی است؛ به‌محض تأیید، اشتراک همین‌جا ارسال می‌شود.",
		"order_expired":    "این مرحله منقضی شده؛ دوباره انتخاب کنید.",
		"cancelled":        "✖️ لغو شد.",
		"price_changed":    "⚠️ قیمت/شرایط تغییر کرده؛ خلاصهٔ به‌روز را بررسی کنید.",
		"stale_button":     "این دکمه قدیمی است؛ منوی فعلی اینجاست.",
		"plan_unavailable": "این پلن دیگر در دسترس نیست؛ دوباره انتخاب کنید.",
		"help":             "ℹ️ <b>راهنما</b>\nاز دکمه‌های منو استفاده کنید یا:\n/start — منوی اصلی\n/mysubs — اشتراک‌های من\n/myorders — سفارش‌های من\n/wallet — کیف پول\n/referral — زیرمجموعه‌گیری\n/tickets — تیکت‌ها\n/support — پشتیبانی\n/rules — قوانین\n/language — زبان\n/cancel — لغو",
		"no_orders":        "🧾 هنوز سفارشی ثبت نکرده‌اید.", "your_orders": "🧾 <b>سفارش‌های من</b>",
		"no_subs":         "📦 هنوز اشتراکی به حساب شما وصل نیست.\nاشتراک بخرید، تست رایگان بگیرید یا اشتراک موجودتان را وصل کنید.",
		"your_subs":       "📦 <b>اشتراک‌های من</b>",
		"support_title":   "🆘 <b>پشتیبانی</b>",
		"support_ask":     "پیام‌تان را در یک پیام بنویسید؛ پاسخ همین‌جا می‌آید.",
		"support_sent":    "✅ درخواست پشتیبانی #%d ارسال شد. پاسخ همین‌جا می‌آید.",
		"support_default": "پشتیبانی از همین ربات است.",
		"support_reply":   "💬 <b>پاسخ پشتیبانی</b>",
		"summary":         "🧾 <b>خلاصه سفارش</b>", "plan": "پلن", "profile": "نوع", "term": "مدت", "days": "روز",
		"lifetime": "مادام‌العمر", "volume": "حجم", "unlimited": "نامحدود", "price": "قیمت",
		"receipt":       "رسید",
		"receipt_photo": "عکس پیوست", "receipt_file": "فایل پیوست",
		"free": "رایگان", "currency": "تومان", "status": "وضعیت", "active": "فعال", "disabled": "غیرفعال",
		"expired_status": "منقضی‌شده", "quota_done": "اتمام حجم",
		"expiry": "انقضا", "days_left": "%d روز مانده", "used": "مصرف", "link": "لینک اشتراک",
		"status_pending": "در انتظار بررسی پرداخت", "status_approved": "تأییدشده", "status_awaiting_payment": "در انتظار پرداخت آنلاین",
		"status_rejected": "ردشده", "status_provisioning": "در حال آماده‌سازی",
		"sub_ready":                  "🎉 <b>اشتراک شما آماده است!</b>",
		"sub_renewed":                "🎉 <b>اشتراک شما تمدید شد!</b>",
		"trial_ready":                "🎉 <b>تست رایگان شما آماده است!</b>",
		"open_link_hint":             "لینک را باز کنید، رمز ثبت بالا را داخل آن وارد کنید و آی‌پی دستگاه‌تان را ثبت کنید.",
		"open_link_hint_no_password": "لینک را باز کنید و داخل آن دکمهٔ «ثبت آی‌پی من» را بزنید تا آی‌پی دستگاه‌تان ثبت شود.",
		"register_secret":            "🔑 رمز ثبت آی‌پی (داخل لینک واردش کنید)",
		"link_title":                 "🔗 <b>اتصال اشتراک</b>",
		"link_ask":                   "آیدی و توکن اشتراک را با فاصله بفرستید (id token). پیام حذف می‌شود.",
		"link_ok":                    "✅ اشتراک به حساب شما وصل شد.", "link_bad": "این آیدی/توکن پیدا نشد.",
		"trial_title": "🧪 <b>تست رایگان</b>",
		"trial_info":  "%s · %d روز · %s", "trial_start": "🧪 شروع تست رایگان",
		"reminder":   "⏰ <b>یادآوری انقضا</b>\nاشتراک %s شما تا %d روز دیگر منقضی می‌شود (%s). برای جلوگیری از قطعی، همین حالا تمدید کنید.",
		"admin_only": "فقط مدیر.", "trial_used": "⛔ برای این حساب قبلاً تست صادر شده است.",
		"trial_disabled": "تست در حال حاضر غیرفعال است.",
		"order_rejected": "❌ <b>سفارش تأیید نشد</b>\nاگر پرداختی انجام داده‌اید، با رسید پرداخت به پشتیبانی پیام بدهید.",
		"order_code":     "کد سفارش", "per_month": "ماهانه حدود %s",
		"validity_start":          "اعتبار از زمان ساخت/تمدید اشتراک شروع می‌شود",
		"resend_receipt":          "🧾 ارسال رسید جدید",
		"resend_prompt":           "🧾 <b>رسید جدید را بفرستید</b>\nرسید را همین‌جا به‌صورت عکس یا متن ارسال کنید تا سفارش دوباره بررسی شود.",
		"receipt_resent":          "✅ <b>رسید جدید ثبت شد</b>\nسفارش شما دوباره در صف بررسی است؛ نتیجه همین‌جا اعلام می‌شود.",
		"resend_limit":            "سقف ارسال رسید جدید برای این سفارش پر شده است؛ از پشتیبانی پیگیری کنید.",
		"resend_unavailable":      "این سفارش در وضعیت ارسال رسید جدید نیست.",
		"reject_reason":           "دلیل رد",
		"faq_title":               "❓ <b>سؤالات متداول</b>",
		"faq_body":                "<b>اعتبار اشتراک از کی شروع می‌شود؟</b>\nاز زمان ساخت یا تمدید اشتراک.\n\n<b>بعد از پرداخت چه می‌شود؟</b>\nرسید بررسی می‌شود و پس از تأیید، لینک اشتراک همین‌جا ارسال می‌شود. وضعیت و کد سفارش در «سفارش‌های من» (داخل اشتراک‌های من) دیده می‌شود.\n\n<b>سفارشم رد شد؛ چه کنم؟</b>\nدلیل رد در پیام ربات نوشته می‌شود؛ با دکمهٔ «ارسال رسید جدید» رسید درست را بفرستید تا دوباره بررسی شود.\n\n<b>لینکم را گم کرده‌ام.</b>\nاز «اشتراک‌های من» دوباره همان لینک و رمز ثبت را بگیرید.\n\n<b>تمدید چطور است؟</b>\nاز دکمهٔ «تمدید» روی اشتراک‌تان؛ قبل از انقضا هم یادآوری با دکمهٔ تمدید می‌آید.",
		"guide_title":             "📖 <b>آموزش و ثبت IP</b>",
		"guide_steps":             "۱) لینک اشتراک‌تان را باز کنید.\n۲) داخل لینک، رمز ثبت را وارد کنید (روی کارت تحویل کنار لینک است و در «اشتراک‌های من» هم هست) و روی همان دستگاه/اتصالی که می‌خواهید استفاده کنید، دکمهٔ ثبت IP را بزنید.\n۳) آدرس‌های DNS نمایش‌داده‌شده در لینک را روی دستگاه تنظیم کنید.\nاگر آی‌پی‌تان عوض شد فقط آی‌پی جدید را داخل لینک (یا مینی‌اپ) ثبت کنید؛ خودکار جای آی‌پی قدیمی می‌نشیند و حذف دستی لازم نیست.\nاگر مشکلی بود، به پشتیبانی پیام بدهید.",
		"guide_steps_no_password": "۱) لینک اشتراک‌تان را باز کنید.\n۲) داخل لینک، روی همان دستگاه/اتصالی که می‌خواهید استفاده کنید، دکمهٔ ثبت IP را بزنید.\n۳) آدرس‌های DNS نمایش‌داده‌شده در لینک را روی دستگاه تنظیم کنید.\nاگر آی‌پی‌تان عوض شد فقط آی‌پی جدید را داخل لینک (یا مینی‌اپ) ثبت کنید؛ خودکار جای آی‌پی قدیمی می‌نشیند و حذف دستی لازم نیست.\nاگر مشکلی بود، به پشتیبانی پیام بدهید.",
		"faq_body_no_password":    "<b>اعتبار اشتراک از کی شروع می‌شود؟</b>\nاز زمان ساخت یا تمدید اشتراک.\n\n<b>بعد از پرداخت چه می‌شود؟</b>\nرسید بررسی می‌شود و پس از تأیید، لینک اشتراک همین‌جا ارسال می‌شود. وضعیت و کد سفارش در «سفارش‌های من» (داخل اشتراک‌های من) دیده می‌شود.\n\n<b>سفارشم رد شد؛ چه کنم؟</b>\nدلیل رد در پیام ربات نوشته می‌شود؛ با دکمهٔ «ارسال رسید جدید» رسید درست را بفرستید تا دوباره بررسی شود.\n\n<b>لینکم را گم کرده‌ام.</b>\nاز «اشتراک‌های من» دوباره همان لینک را بگیرید.\n\n<b>تمدید چطور است؟</b>\nاز دکمهٔ «تمدید» روی اشتراک‌تان؛ قبل از انقضا هم یادآوری با دکمهٔ تمدید می‌آید.",
		"dns":                     "DNS",
	},
}

// sbTrNoPassword picks the no-password variant of a buyer text
// when the master opt-in is on (guide/FAQ/delivery hint), so no
// registration-secret instruction reaches the buyer.
func (rt *salesBotRuntime) sbTrNoPassword(lang, key string) string {
	if rt.ws.ipRegisterNoPassword() {
		if v := sbTr(lang, key+"_no_password"); v != "" {
			return v
		}
	}
	return sbTr(lang, key)
}

func sbTr(lang, key string) string {
	if m, ok := salesBotText[lang]; ok {
		if v, ok := m[key]; ok {
			return v
		}
	}
	return salesBotText["en"][key]
}

// sbGamingProfile migrates any legacy social/combined (or unknown)
// profile value to gaming. The bot sells gaming only; old sessions,
// orders and subscriptions keep working as gaming.
func sbGamingProfile(profile string) string {
	if n := matcher.NormalizePlan(profile); n != "" {
		return n
	}
	return matcher.PlanGaming
}

func sbProfileLabel(profile, lang string) string {
	_ = sbGamingProfile(profile)
	if lang == "fa" {
		return "گیمینگ"
	}
	return "Gaming"
}

func sbProfileIcon(profile string) string {
	_ = sbGamingProfile(profile)
	return "🎮"
}

func sbProfileDesc(profile, lang string) string {
	_ = sbGamingProfile(profile)
	return sbTr(lang, "desc_gaming")
}

// sbEsc escapes operator/buyer-supplied text for the HTML screens.
func sbEsc(s string) string { return html.EscapeString(s) }

// sbScrubBuyerText is the last line of defence for buyer-facing copy:
// no outgoing message may name the upstream arrangement behind the
// shop, even when an operator-written custom text (welcome, rules,
// support, payment note, broadcast, reply) mentions it. Applied to
// every send/edit/caption in this file.
// The patterns themselves name the upstream arrangement, so they are
// stored XOR-obfuscated and decoded at startup: a plain `strings` scan of
// the shipped binary must not hand out the very names this scrubber hides.
// (Light obfuscation only; not a security
// boundary.)
var sbPatternMask = []byte{0x4d, 0x91, 0x27, 0xe4, 0x6b, 0x18, 0xad, 0x5a}

func sbPattern(encoded []byte, seed int) *regexp.Regexp {
	plain := make([]byte, len(encoded))
	for i, b := range encoded {
		plain[i] = b ^ sbPatternMask[(i+seed)%len(sbPatternMask)] ^ byte(seed*29+i*7)
	}
	return regexp.MustCompile(string(plain))
}

var sbForbiddenBuyerRefs = []struct {
	re   *regexp.Regexp
	with string
}{
	{sbPattern([]byte{0xa4, 0x3c, 0xa6, 0x70, 0x4d, 0x84, 0x7e, 0x66, 0xaa, 0x08, 0xe2, 0x5d, 0x47, 0xb3, 0x44, 0xa4, 0x64, 0xda, 0x12, 0xa8, 0xd3, 0x72, 0x99, 0xaf, 0x7a, 0x98, 0x5f, 0xde, 0x89}, 1), "اشتراک"},
	{sbPattern([]byte{0x35, 0x9a, 0x4a, 0x7e, 0x89, 0x66, 0x44, 0x98, 0x3a, 0xf9, 0xb7, 0xec, 0x08, 0xbf, 0xb0, 0x5c, 0xe8, 0x39}, 2), "اشتراک"},
	{sbPattern([]byte{0x6a, 0x8b, 0xa4, 0x47, 0xf0, 0xb3, 0x4c, 0xdc, 0x41, 0x24, 0x00, 0xd1, 0x42, 0x27, 0x82, 0x3f, 0x92, 0xd9, 0x14, 0xf4, 0x61, 0x14, 0xb8, 0x75, 0xc3, 0xdc, 0x49, 0xca, 0x6b, 0xb6, 0x06, 0xce, 0x55, 0x8c, 0xd9}, 3), "فروشگاه"},
	{sbPattern([]byte{0x37, 0x5c, 0x46, 0xfa, 0xb0, 0x67, 0xca, 0x35, 0xa2, 0xd9, 0x4b, 0xe8, 0xae, 0x2e, 0x90, 0x57, 0xea, 0x9f}, 4), "shop"},
	{sbPattern([]byte{0x51, 0x86, 0x1d, 0x5a, 0xe5, 0x1b, 0x87, 0x18, 0x8d, 0x0e, 0xa7, 0x4a, 0xf1, 0x13, 0xa6, 0x4b, 0xb0, 0x7d, 0xe7, 0x80, 0x00}, 5), "سرویس"},
	{sbPattern([]byte{0x2b, 0xd0, 0x98, 0x7b, 0x8e, 0x50, 0xdd, 0xb3, 0x39, 0xd6, 0xd5, 0x36, 0x56, 0xc6, 0x08, 0x6a, 0xc1, 0x09, 0x04, 0xd0}, 6), "service"},
	{sbPattern([]byte{0x48, 0x1b, 0x90, 0x60, 0xd8, 0x09, 0x35, 0xe2, 0x80, 0xc1, 0x58, 0x8c}, 7), "اشتراک"},
	{sbPattern([]byte{0x8d, 0x41, 0xb8, 0x30, 0x33, 0x71, 0xd3, 0x2a, 0x0e, 0xd3, 0x67, 0x8a, 0x34, 0x28, 0xba, 0x6e, 0x49, 0xac}, 8), "subscription"},
	{sbPattern([]byte{0x4d, 0xae, 0x2f, 0xc2, 0xe1, 0x2f, 0xad, 0xca}, 9), "مدیریت"},
	{sbPattern([]byte{0x2d, 0xf2, 0x32, 0x06, 0xcf, 0x7d, 0x6c, 0xa3, 0x0e, 0xf1, 0x66, 0x05, 0x87, 0x45}, 10), "shop"},
}

var sbExampleHostRe = regexp.MustCompile(`(?i)([a-z0-9-]+\.)*example\.(com|net|org)`)

func sbScrubBuyerText(text string) string {
	text = sbExampleHostRe.ReplaceAllString(text, "اشتراک")
	for _, f := range sbForbiddenBuyerRefs {
		text = f.re.ReplaceAllString(text, f.with)
	}
	return text
}

func sbQuotaText(gb float64, lang string) string {
	if gb <= 0 {
		return sbTr(lang, "unlimited")
	}
	return fmt.Sprintf("%g GB", gb)
}

func sbDurationText(months, days int, lang string) string {
	if months <= 0 {
		return sbDaysText(days, lang)
	}
	monthWord := shopText(lang, "ماه", "month(s)")
	if days <= 0 {
		return fmt.Sprintf("%d %s", months, monthWord)
	}
	return fmt.Sprintf("%d %s + %d %s", months, monthWord, days, sbTr(lang, "days"))
}

func sbDaysText(days int, lang string) string {
	if days <= 0 {
		return sbTr(lang, "lifetime")
	}
	return fmt.Sprintf("%d %s", days, sbTr(lang, "days"))
}

// sbFmtDate is the one buyer-facing date: Jalali, Asia/Tehran —
// the same day the portal and mini-app show.
func sbFmtDate(unix int64) string {
	return formatJalaliTehran(unix)
}

func sbDaysLeft(now, expiry int64) int64 {
	if expiry <= now {
		return 0
	}
	return (expiry - now + 86399) / 86400
}

func sbFormatPrice(price int64, lang string) string {
	if price == 0 {
		return sbTr(lang, "free")
	}
	s := strconv.FormatInt(price, 10)
	var out []byte
	for i, c := range []byte(s) {
		if i > 0 && (len(s)-i)%3 == 0 {
			out = append(out, ',')
		}
		out = append(out, c)
	}
	return string(out) + " " + sbTr(lang, "currency")
}

// sbOrderCode is the short human order code shown to buyer and admin.
func sbOrderCode(orderID string) string {
	clean := make([]byte, 0, len(orderID))
	for i := 0; i < len(orderID); i++ {
		c := orderID[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') {
			clean = append(clean, c)
		}
	}
	code := strings.ToUpper(string(clean))
	if len(code) > 8 {
		code = code[:8]
	}
	if code == "" {
		code = "--------"
	}
	return "ORD-" + code
}

// sbMonthlyEquivalent is the approximate per-month price for plan
// comparison (0 = hide, e.g. short plans).
func sbMonthlyEquivalent(price int64, days int) int64 {
	if price <= 0 || days < 28 {
		return 0
	}
	return (price*30 + int64(days)/2) / int64(days)
}

// Ready-made rejection reasons; short picker codes keep callback_data
// well under Telegram's 64-byte cap.
var sbRejectPicker = map[string]string{
	"1": "receipt_unreadable", "2": "amount_mismatch",
	"3": "payment_not_found", "4": "duplicate", "5": "other",
}

const sbMaxReceiptResubmits = 3

func sbRejectReasonLabel(reason, lang string) string {
	labels := map[string][2]string{
		"receipt_unreadable": {"رسید خوانا نیست", "The receipt is not readable"},
		"amount_mismatch":    {"مبلغ واریزی با مبلغ سفارش یکی نیست", "The paid amount does not match the order"},
		"payment_not_found":  {"واریزی پیدا نشد", "The payment was not found"},
		"duplicate":          {"رسید تکراری است", "Duplicate receipt"},
		"other":              {"نیاز به بررسی بیشتر", "Needs further checking"},
	}
	pair, ok := labels[reason]
	if !ok {
		return ""
	}
	if lang == "fa" {
		return pair[0]
	}
	return pair[1]
}

func sbTruncateRunes(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max])
}

// --- stored state ---------------------------------------------------------------

type salesBotSession struct {
	Kind          string  `json:"kind,omitempty"` // new|renewal
	Profile       string  `json:"profile,omitempty"`
	PlanID        string  `json:"plan_id,omitempty"`
	PanelClientID string  `json:"panel_client_id,omitempty"`
	ReceiptText   string  `json:"receipt_text,omitempty"`
	ReceiptFileID string  `json:"receipt_file_id,omitempty"`
	ReceiptKind   string  `json:"receipt_kind,omitempty"` // photo|document
	Nonce         string  `json:"nonce,omitempty"`
	SnapPrice     int64   `json:"snap_price,omitempty"`
	SnapDays      int     `json:"snap_days,omitempty"`
	SnapMonths    int     `json:"snap_months,omitempty"`
	SnapQuotaGB   float64 `json:"snap_quota_gb,omitempty"`
	SnapProfile   string  `json:"snap_profile,omitempty"`
	ExpiresAt     int64   `json:"expires_at,omitempty"`
	ResendOrderID string  `json:"resend_order_id,omitempty"`
	TrialNonce    string  `json:"trial_nonce,omitempty"`
	TrialProfile  string  `json:"trial_profile,omitempty"`
	TrialDays     int     `json:"trial_days,omitempty"`
	TrialQuotaGB  float64 `json:"trial_quota_gb,omitempty"`
	// Admin step-by-step flow (SessionState "adm_input"): which step,
	// its target (request id / plan id / card number), a draft text
	// (broadcast), the prompt message to edit in place, and the
	// section to go back to.
	AdminKind   string `json:"admin_kind,omitempty"`
	AdminTarget string `json:"admin_target,omitempty"`
	AdminText   string `json:"admin_text,omitempty"`
	AdminMsgID  int64  `json:"admin_msg_id,omitempty"`
	AdminBack   string `json:"admin_back,omitempty"`
	// Shop layer (sales_shop.go): applied discount code, a wallet
	// top-up amount being charged, the ticket being replied to.
	CouponCode   string `json:"coupon_code,omitempty"`
	TopupAmount  int64  `json:"topup_amount,omitempty"`
	TicketID     int64  `json:"ticket_id,omitempty"`
	PayGatewayID string `json:"pay_gateway_id,omitempty"`
	// Split payment (sales_shop.go): the pay method chosen for a
	// card receipt still being collected ("wallet_card") and the
	// wallet share quoted on that card screen. The share is only
	// debited when the order is created from the receipt, and only
	// if the balance still yields exactly that share.
	UserID      int64  `json:"user_id,omitempty"`
	PayMethod   string `json:"pay_method,omitempty"`
	WalletShare int64  `json:"wallet_share,omitempty"`
	// PanelProductID is the panel product the buyer picked on
	// the panel screen (payg or manual), carried through the
	// pay-choice / receipt steps into the order snapshot.
	PanelProductID   string `json:"panel_product_id,omitempty"`
	TransferTargetID int64  `json:"transfer_target_id,omitempty"`
	TransferNonce    string `json:"transfer_nonce,omitempty"`
}

type salesBotUser struct {
	ID              int64           `json:"id"`
	Username        string          `json:"username,omitempty"`
	Lang            string          `json:"lang,omitempty"`
	RulesAcceptedAt int64           `json:"rules_accepted_at,omitempty"`
	RulesVersion    string          `json:"rules_version,omitempty"`
	SessionState    string          `json:"session_state,omitempty"`
	Session         salesBotSession `json:"session,omitempty"`
	FirstSeenAt     int64           `json:"first_seen_at,omitempty"`
	UpdatedAt       int64           `json:"updated_at,omitempty"`
	// Shop layer: wallet balance (toman, ledger in state.WalletTxns),
	// the referrer who invited this buyer, and this buyer's own
	// referral code (generated lazily, stable once set).
	// MenuSection is the main-menu section the user last opened
	// ("dns" default, "panel" master-only).
	MenuSection   string `json:"menu_section,omitempty"`
	WalletBalance int64  `json:"wallet_balance,omitempty"`
	ReferrerID    int64  `json:"referrer_id,omitempty"`
	RefCode       string `json:"ref_code,omitempty"`
}

type salesBotOrder struct {
	ID             string  `json:"id"`
	Kind           string  `json:"kind"` // new|renewal
	TelegramUserID int64   `json:"telegram_user_id"`
	Username       string  `json:"username,omitempty"`
	PlanID         string  `json:"plan_id"`
	Profile        string  `json:"profile"`
	Price          int64   `json:"price"`
	Days           int     `json:"days"`
	Months         int     `json:"duration_months,omitempty"`
	QuotaGB        float64 `json:"quota_gb"`
	TrafficReset   string  `json:"traffic_reset,omitempty"`
	// MaxClients snapshots the plan device cap at order time
	// (round 81) so a later plan edit cannot change a paid order.
	MaxClients    int    `json:"max_clients,omitempty"`
	ReceiptText   string `json:"receipt_text,omitempty"`
	ReceiptFileID string `json:"receipt_file_id,omitempty"`
	// ReceiptData is a web-uploaded receipt image (data URL,
	// round 34 reseller wallet self-charge). Never returned in
	// order views; the admin receipt endpoint streams it.
	ReceiptData string `json:"receipt_data,omitempty"`
	// HasReceipt is view-only (set on copies): a receipt image
	// exists (Telegram file or web upload).
	HasReceipt bool `json:"has_receipt,omitempty"`
	// WebResellerID marks a panel order placed from the reseller
	// web panel (no Telegram buyer): the panel it charges is
	// this reseller, resolved without a Telegram-id match.
	WebResellerID    string `json:"web_reseller_id,omitempty"`
	ReceiptKind      string `json:"receipt_kind,omitempty"`
	Status           string `json:"status"` // pending|provisioning|approved|rejected
	PanelClientID    string `json:"panel_client_id,omitempty"`
	DedupeKey        string `json:"dedupe_key,omitempty"`
	PreExpiry        int64  `json:"pre_expiry,omitempty"`
	DecidedBy        string `json:"decided_by,omitempty"`
	DecidedAt        int64  `json:"decided_at,omitempty"`
	ReceiptHash      string `json:"receipt_hash,omitempty"`
	RejectReason     string `json:"reject_reason,omitempty"`
	ReceiptResubmits int    `json:"receipt_resubmits,omitempty"`
	// TrafficResetDone now marks "renewal traffic applied"
	// (round 80: usage is preserved, remaining volume carries
	// over — nothing is reset). The name stays for stored
	// orders: one already marked under the old reset semantics
	// must not gain the plan volume a second time.
	TrafficResetDone bool `json:"traffic_reset_done,omitempty"`
	// Pre-traffic snapshot (round 80): the client's limit/usage
	// captured and persisted before the renewal update, so the
	// resulting quota is a deterministic absolute value and a
	// retry after a crash recomputes the same quota instead of
	// adding the plan volume again.
	PreTrafficSnapshot  bool    `json:"pre_traffic_snapshot,omitempty"`
	PreTrafficLimitGB   float64 `json:"pre_traffic_limit_gb,omitempty"`
	PreTrafficUsedBytes uint64  `json:"pre_traffic_used_bytes,omitempty"`
	CreatedAt           int64   `json:"created_at"`
	UpdatedAt           int64   `json:"updated_at"`
	// Shop layer. Kind gains "topup" (wallet charge, no plan) and
	// Status gains "awaiting_payment" (online payment created, not
	// yet verified). Price is always the amount the buyer pays;
	// ListPrice/Discount* record how it was reached. Paid marks
	// money actually received (wallet debit / verified online
	// payment) so a later rejection refunds to the wallet instead
	// of silently keeping it.
	ListPrice      int64  `json:"list_price,omitempty"`
	DiscountCode   string `json:"discount_code,omitempty"`
	DiscountAmount int64  `json:"discount_amount,omitempty"`
	CouponCounted  bool   `json:"coupon_counted,omitempty"`
	PayMethod      string `json:"pay_method,omitempty"` // card|wallet|online|free|wallet_online|wallet_card (split: wallet share + external share)
	GatewayID      string `json:"gateway_id,omitempty"`
	GatewayRef     string `json:"gateway_ref,omitempty"`
	GatewayTxID    string `json:"gateway_tx_id,omitempty"`
	Paid           bool   `json:"paid,omitempty"`
	PaidAt         int64  `json:"paid_at,omitempty"`
	// WalletUsed is the wallet share debited at order creation
	// (the whole Price for a wallet payment, min(balance, Price)
	// for a split payment, 0 otherwise); the external share the
	// gateway/card must collect is Price-WalletUsed. The two
	// refunded flags make each share return exactly once, however
	// often rejection/refund runs.
	WalletUsed       int64 `json:"wallet_used,omitempty"`
	WalletRefunded   bool  `json:"wallet_refunded,omitempty"`
	ExternalRefunded bool  `json:"external_refunded,omitempty"`
	// MoneyPending (round 20): a wallet credit/refund for this
	// order could not be applied (walletMove refused, e.g.
	// balance overflow). The order stays in an admin-review /
	// retryable state instead of reading approved/refunded
	// while the money never moved.
	MoneyPending       bool  `json:"money_pending,omitempty"`
	CommissionAmount   int64 `json:"commission_amount,omitempty"`
	CommissionCredited bool  `json:"commission_credited,omitempty"`
	CallbackAttempts   int   `json:"callback_attempts,omitempty"`
	CallbackWindowAt   int64 `json:"callback_window_at,omitempty"`
	// CallbackInFlightAt stamps a gateway callback between phase 1
	// (attempt reserved) and phase 2 (settle), while verification
	// runs lock-free (round 14). A reseller delete refuses while
	// it is fresh so verified money always has its order to land
	// in; a crash leaves it to age out of the window.
	CallbackInFlightAt int64 `json:"callback_in_flight_at,omitempty"`
	ApprovedHooksDone  bool  `json:"approved_hooks_done,omitempty"`
	// FirstBuyReserved marks the one pending order holding the
	// buyer's first-buy discount slot (round 7): while it is
	// pending/awaiting/provisioning no second order may quote or
	// charge the first-buy percent; rejection/expiry frees it.
	FirstBuyReserved bool `json:"first_buy_reserved,omitempty"`
	// PaymentExpiresAt bounds awaiting_payment (round 7): past it
	// the sweep rejects the order and releases coupon + wallet
	// share exactly once. Zero on legacy orders = CreatedAt+TTL.
	PaymentExpiresAt int64 `json:"payment_expires_at,omitempty"`
	// GatewayRate is the conversion rate snapshot at payment
	// creation for rate-based gateways (NOWPayments
	// toman_per_usd, Plisio toman_per_trx), round 13: verify
	// judges the paid crypto amount against THIS rate, so an
	// admin rate edit between create and callback can neither
	// reject a correctly paid invoice nor accept an underpaid
	// one. Zero on legacy orders (verify falls back to the
	// configured rate, the only rate those orders ever had).
	GatewayRate float64 `json:"gateway_rate,omitempty"`
	// Panel offer snapshot (kind "panel" only): the duration/user
	// caps the buyer saw at order creation. An admin edit between
	// creation and approval must not change what was bought.
	// PanelOfferSnapshot=false on legacy orders = caps untouched,
	// exactly the pre-feature behaviour.
	PanelOfferSnapshot bool `json:"panel_offer_snapshot,omitempty"`
	PanelDurationDays  int  `json:"panel_duration_days,omitempty"`
	// PanelDurationMonths / PanelPricePerUserMonth snapshot the
	// monthly model (round 84): calendar-month term and the
	// per-user-month rate the fixed price was derived from.
	PanelDurationMonths    int   `json:"panel_duration_months,omitempty"`
	PanelPricePerUserMonth int64 `json:"panel_price_per_user_month,omitempty"`
	PanelMaxUsers          int   `json:"panel_max_users,omitempty"`
	// Panel product snapshot: which product/model was bought
	// and, for manual («دستی»), its traffic cap. Empty mode on
	// a legacy snapshot order reads as payg (the only model
	// that existed when it was created).
	PanelProductID    string  `json:"panel_product_id,omitempty"`
	PanelBillingMode  string  `json:"panel_billing_mode,omitempty"`
	PanelTrafficCapGB float64 `json:"panel_traffic_cap_gb,omitempty"`
	// Continue-payment link claim (120s reuse window).
	PayLinkURL     string `json:"pay_link_url,omitempty"`
	PayLinkGateway string `json:"pay_link_gateway,omitempty"`
	PayLinkClaimAt int64  `json:"pay_link_claim_at,omitempty"`
}

type salesBotSubscription struct {
	TelegramUserID int64  `json:"telegram_user_id"`
	PanelClientID  string `json:"panel_client_id"`
	Profile        string `json:"profile,omitempty"`
	PlanID         string `json:"plan_id,omitempty"`
	ExpiresAt      int64  `json:"expires_at,omitempty"`
	CreatedAt      int64  `json:"created_at"`
	UpdatedAt      int64  `json:"updated_at"`
	// Wallet auto-renew with buyer-confirmed amount cap and a
	// per-expiry claim so one expiry is charged at most once.
	AutoRenew            bool  `json:"auto_renew,omitempty"`
	AutoRenewMaxAmount   int64 `json:"auto_renew_max_amount,omitempty"`
	AutoRenewClaimExpiry int64 `json:"auto_renew_claim_expiry,omitempty"`
	// AutoRenewClaimAt stamps when the claim was taken (round 86)
	// so a claim orphaned by a crash between saving the claim and
	// creating the order can age out instead of burning the whole
	// cycle. Zero on pre-round-86 claims (legacy: no timestamp).
	AutoRenewClaimAt int64 `json:"auto_renew_claim_at,omitempty"`
}

type salesBotRequest struct {
	ID             int64  `json:"id"`
	Kind           string `json:"kind"`
	TelegramUserID int64  `json:"telegram_user_id"`
	Username       string `json:"username,omitempty"`
	Text           string `json:"text"`
	FileID         string `json:"file_id,omitempty"`
	FileKind       string `json:"file_kind,omitempty"`
	Status         string `json:"status"` // pending|answered
	DecidedBy      string `json:"decided_by,omitempty"`
	DecidedAt      int64  `json:"decided_at,omitempty"`
	CreatedAt      int64  `json:"created_at"`
	UpdatedAt      int64  `json:"updated_at"`
}

type salesBotTrialClaim struct {
	TelegramUserID int64  `json:"telegram_user_id"`
	Username       string `json:"username,omitempty"`
	PanelClientID  string `json:"panel_client_id,omitempty"`
	CreatedAt      int64  `json:"created_at"`
}

type salesBotState struct {
	Users          map[string]*salesBotUser         `json:"users,omitempty"`
	Orders         map[string]*salesBotOrder        `json:"orders,omitempty"`
	Subscriptions  map[string]*salesBotSubscription `json:"subscriptions,omitempty"` // by panel client id
	Requests       map[string]*salesBotRequest      `json:"requests,omitempty"`
	NextRequestID  int64                            `json:"next_request_id,omitempty"`
	Reminders      map[string]int64                 `json:"reminders,omitempty"` // client|bucket|expiry -> sent_at
	TrialClaims    map[string]*salesBotTrialClaim   `json:"trial_claims,omitempty"`
	ConnectHash    string                           `json:"connect_code_hash,omitempty"`
	ConnectExpires int64                            `json:"connect_code_expires_at,omitempty"`
	Processed      []int64                          `json:"processed_updates,omitempty"`
	BlockedUsers   map[string]bool                  `json:"blocked_users,omitempty"`
	LinkAttempts   map[string][]int64               `json:"link_attempts,omitempty"`
	// Shop layer (sales_shop.go). Everything money-shaped lives in
	// this same state blob, so one saveState() is the atomic commit
	// for a wallet debit + order + coupon redemption together.
	Coupons map[string]*salesCoupon `json:"coupons,omitempty"`
	// CodeAttempts holds failed coupon/gift redemption timestamps
	// per user+kind ("coupon:<uid>" / "gift:<uid>") for the
	// guessing rate limit in sales_shop.go (round 9).
	CodeAttempts map[string][]int64      `json:"code_attempts,omitempty"`
	WalletTxns   []salesWalletTxn        `json:"wallet_txns,omitempty"`
	Tickets      map[string]*salesTicket `json:"tickets,omitempty"`
	NextTicketID int64                   `json:"next_ticket_id,omitempty"`
	Shop         salesShopConfig         `json:"shop,omitempty"`
	RecentErrors []string                `json:"recent_errors,omitempty"`
	// Mini-app auth/idempotency (sales_miniapp.go): consumed
	// initData hashes, issued session tokens (hashed), and stored
	// mutating-action responses keyed by idempotency key.
	MiniAppInitSeen map[string]int64             `json:"miniapp_init_seen,omitempty"`
	MiniAppSessions map[string]miniAppSession    `json:"miniapp_sessions,omitempty"`
	MiniAppIdem     map[string]miniAppIdemRecord `json:"miniapp_idem,omitempty"`
	// BroadcastQueue is the durable retry queue for broadcast
	// deliveries that failed (rate limit, transient network):
	// failures used to be dropped silently, and a scheduled
	// broadcast with partial delivery either lost the rest or
	// re-sent to everyone on retry.
	BroadcastQueue []salesBroadcastRetry `json:"broadcast_queue,omitempty"`
	// loadErr marks a state that could not be read: saving it would
	// overwrite the real record with an empty one, so save refuses.
	loadErr error `json:"-"`
	// savedHash/savedKey are the dirty check (round 11): the hash
	// of the state as last loaded/saved under savedKey. saveState
	// used to rewrite (encrypt + fsync) the whole blob on every
	// call, changed or not — several times per bot update and per
	// payment callback.
	savedHash string `json:"-"`
	savedKey  string `json:"-"`
}

// salesBotStateHash is the canonical dirty-check hash. Go marshals
// maps with sorted keys, so equal states hash equal.
func salesBotStateHash(st *salesBotState) string {
	if st == nil {
		return ""
	}
	raw, err := json.Marshal(st)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// markSalesBotStateSaved records the as-stored hash for key.
func markSalesBotStateSaved(st *salesBotState, key string) {
	if st == nil {
		return
	}
	st.savedKey = key
	st.savedHash = salesBotStateHash(st)
}

// markSalesBotStateLoaded records the dirty baseline at load as
// the hash of the RAW stored bytes (round 12). The old version
// re-read the blob and ran it through generic unmarshal/marshal
// round-trips (plus two struct marshals) on every load, several
// times per bot update. Our own saves store exactly
// json.Marshal(state), so an unchanged state hashes equal to the
// raw bytes; a legacy record (dropped fields, pre-migration
// profiles, foreign key order) hashes different, so the next
// saveState persists the migration instead of the dirty check
// skipping it forever — at the cost of at most one rewrite.
func (ws *WebServer) markSalesBotStateLoaded(st *salesBotState, key string) {
	if st == nil {
		return
	}
	st.savedKey = key
	st.savedHash = ""
	if ws.db == nil {
		return
	}
	raw, ok, err := ws.db.GetSettingRaw(key)
	if err != nil || !ok || len(raw) == 0 {
		return // absent: first save creates the record
	}
	sum := sha256.Sum256(raw)
	st.savedHash = hex.EncodeToString(sum[:])
}

// readSalesBotState loads the state blob ONCE (round 12): the raw
// bytes are unmarshalled into st and hashed for the dirty
// baseline in the same pass, instead of GetSetting decrypting the
// blob and markSalesBotStateLoaded decrypting it again.
func (ws *WebServer) readSalesBotState(key string, st *salesBotState) error {
	st.savedKey = key
	st.savedHash = ""
	if ws.db == nil {
		return nil
	}
	raw, ok, err := ws.db.GetSettingRaw(key)
	if err != nil {
		return err
	}
	if !ok || len(raw) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw, st); err != nil {
		return err
	}
	sum := sha256.Sum256(raw)
	st.savedHash = hex.EncodeToString(sum[:])
	return nil
}

// salesBotStateDirty reports whether st differs from its
// loaded/last-saved snapshot under key. A state with no snapshot
// (hand-built, or first save) is always dirty.
func salesBotStateDirty(st *salesBotState, key string) bool {
	if st == nil || st.savedHash == "" || st.savedKey != key {
		return true
	}
	return salesBotStateHash(st) != st.savedHash
}

type salesBroadcastRetry struct {
	ID       string `json:"id,omitempty"`
	ChatID   int64  `json:"chat_id"`
	Text     string `json:"text"`
	Attempts int    `json:"attempts"`
	NextAt   int64  `json:"next_at"`
}

// pruneSalesBotState bounds the state blob: it is rewritten whole on
// every save, so unbounded history (reminders, attempts, closed
// tickets, old terminal orders) made every bot update slower and
// the blob bigger forever. Money/order history that matters is
// kept; only terminal, long-dead records go.
func pruneSalesBotState(st *salesBotState, now int64) {
	if st == nil {
		return
	}
	for k, sentAt := range st.Reminders {
		if sentAt < now-180*86400 {
			delete(st.Reminders, k)
		}
	}
	for k, attempts := range st.LinkAttempts {
		kept := attempts[:0]
		for _, at := range attempts {
			if at > now-86400 {
				kept = append(kept, at)
			}
		}
		if len(kept) == 0 {
			delete(st.LinkAttempts, k)
		} else {
			st.LinkAttempts[k] = kept
		}
	}
	for k, exp := range st.MiniAppInitSeen {
		if exp < now {
			delete(st.MiniAppInitSeen, k)
		}
	}
	for k, sess := range st.MiniAppSessions {
		if sess.ExpiresAt > 0 && sess.ExpiresAt < now {
			delete(st.MiniAppSessions, k)
		}
	}
	for k, rec := range st.MiniAppIdem {
		// Pending reservations never expire (round 13): dropping
		// one would let its key execute a second time.
		if !rec.Pending && rec.At > 0 && rec.At < now-86400 {
			delete(st.MiniAppIdem, k)
		}
	}
	// Idempotency count cap (round 9, hardened round 10): the
	// 24h expiry alone let a burst of distinct keys grow the
	// blob without bound inside a day. But plain oldest-first
	// eviction past the global cap could delete a FINANCIAL
	// record still inside its window — its key then replays as
	// a second charge. Eviction order is therefore: cheap
	// (non-financial) records oldest-first, then financial
	// records that are no longer fresh, and fresh financial
	// records are never evicted by the cap (the map may sit
	// briefly over cap until they age or expire; the store-side
	// per-user caps in miniAppIdemStore bound new growth).
	if len(st.MiniAppIdem) > miniAppIdemCap {
		const idemFreshSecs = 3600
		type idemAge struct {
			key       string
			at        int64
			financial bool
		}
		ages := make([]idemAge, 0, len(st.MiniAppIdem))
		for k, rec := range st.MiniAppIdem {
			if rec.Pending {
				continue // never evicted (round 13)
			}
			ages = append(ages, idemAge{k, rec.At, rec.financial()})
		}
		// Tier 0: cheap. Tier 1: financial, not fresh. Tier 2:
		// fresh financial (protected). Oldest first in a tier.
		tier := func(a idemAge) int {
			if !a.financial {
				return 0
			}
			if a.at > 0 && now-a.at < idemFreshSecs {
				return 2
			}
			return 1
		}
		sort.Slice(ages, func(i, j int) bool {
			if tier(ages[i]) != tier(ages[j]) {
				return tier(ages[i]) < tier(ages[j])
			}
			if ages[i].at != ages[j].at {
				return ages[i].at < ages[j].at
			}
			return ages[i].key < ages[j].key
		})
		excess := len(st.MiniAppIdem) - miniAppIdemCap
		for _, a := range ages {
			if excess <= 0 || tier(a) == 2 {
				break
			}
			delete(st.MiniAppIdem, a.key)
			excess--
		}
	}
	for k, attempts := range st.CodeAttempts {
		kept := attempts[:0]
		for _, at := range attempts {
			if at > now-3600 {
				kept = append(kept, at)
			}
		}
		if len(kept) == 0 {
			delete(st.CodeAttempts, k)
		} else {
			st.CodeAttempts[k] = kept
		}
	}
	if len(st.Processed) > 500 {
		st.Processed = st.Processed[len(st.Processed)-500:]
	}
	if len(st.RecentErrors) > 20 {
		st.RecentErrors = st.RecentErrors[:20]
	}
	if len(st.WalletTxns) > 10000 {
		st.WalletTxns = st.WalletTxns[len(st.WalletTxns)-10000:]
	}
	for id, o := range st.Orders {
		if o != nil && o.Status == "rejected" && o.UpdatedAt > 0 && o.UpdatedAt < now-180*86400 {
			delete(st.Orders, id)
		}
	}
	for id, r := range st.Requests {
		if r != nil && r.Status == "answered" && r.UpdatedAt > 0 && r.UpdatedAt < now-180*86400 {
			delete(st.Requests, id)
		}
	}
	for id, t := range st.Tickets {
		if t != nil && t.Status == "closed" && t.UpdatedAt > 0 && t.UpdatedAt < now-180*86400 {
			delete(st.Tickets, id)
		}
	}
	if len(st.Shop.Scheduled) > 0 {
		kept := st.Shop.Scheduled[:0]
		for _, item := range st.Shop.Scheduled {
			if item.SentAt > 0 && item.SentAt < now-90*86400 {
				continue
			}
			kept = append(kept, item)
		}
		st.Shop.Scheduled = kept
	}
	// Broadcast retry queue: drop exhausted entries.
	if len(st.BroadcastQueue) > 0 {
		kept := st.BroadcastQueue[:0]
		for _, q := range st.BroadcastQueue {
			if q.Attempts < 5 {
				kept = append(kept, q)
			}
		}
		st.BroadcastQueue = kept
	}
}

func (ws *WebServer) loadSalesBotState() *salesBotState {
	st, _ := ws.loadSalesBotStateErr()
	return st
}

func (ws *WebServer) loadSalesBotStateErr() (*salesBotState, error) {
	st := &salesBotState{}
	if ws.db != nil {
		if err := ws.readSalesBotState(salesBotStateKey(ws.salesScope), st); err != nil {
			st.loadErr = err
			st.Users = map[string]*salesBotUser{}
			st.Orders = map[string]*salesBotOrder{}
			st.Subscriptions = map[string]*salesBotSubscription{}
			st.Requests = map[string]*salesBotRequest{}
			st.Reminders = map[string]int64{}
			st.TrialClaims = map[string]*salesBotTrialClaim{}
			st.BlockedUsers = map[string]bool{}
			st.LinkAttempts = map[string][]int64{}
			st.Coupons = map[string]*salesCoupon{}
			st.Tickets = map[string]*salesTicket{}
			st.Shop.ensure()
			return st, err
		}
	}
	if st.Users == nil {
		st.Users = map[string]*salesBotUser{}
	}
	if st.Orders == nil {
		st.Orders = map[string]*salesBotOrder{}
	}
	if st.Subscriptions == nil {
		st.Subscriptions = map[string]*salesBotSubscription{}
	}
	if st.Requests == nil {
		st.Requests = map[string]*salesBotRequest{}
	}
	if st.Reminders == nil {
		st.Reminders = map[string]int64{}
	}
	if st.TrialClaims == nil {
		st.TrialClaims = map[string]*salesBotTrialClaim{}
	}
	if st.BlockedUsers == nil {
		st.BlockedUsers = map[string]bool{}
	}
	if st.LinkAttempts == nil {
		st.LinkAttempts = map[string][]int64{}
	}
	if st.Coupons == nil {
		st.Coupons = map[string]*salesCoupon{}
	}
	if st.Tickets == nil {
		st.Tickets = map[string]*salesTicket{}
	}
	st.Shop.ensure()
	// Gaming-only migration: legacy social/combined sessions, orders
	// and linked subscriptions become gaming in memory and persist as
	// gaming on the next saveState.
	for _, u := range st.Users {
		if u == nil {
			continue
		}
		if u.Session.Profile != "" {
			u.Session.Profile = sbGamingProfile(u.Session.Profile)
		}
		if u.Session.SnapProfile != "" {
			u.Session.SnapProfile = sbGamingProfile(u.Session.SnapProfile)
		}
		if u.Session.TrialProfile != "" {
			u.Session.TrialProfile = sbGamingProfile(u.Session.TrialProfile)
		}
	}
	for _, o := range st.Orders {
		if o != nil && o.Profile != "" {
			o.Profile = sbGamingProfile(o.Profile)
		}
	}
	for _, sub := range st.Subscriptions {
		if sub != nil && sub.Profile != "" {
			sub.Profile = sbGamingProfile(sub.Profile)
		}
	}
	return st, nil
}

func (ws *WebServer) saveSalesBotState(st *salesBotState) error {
	if st != nil && st.loadErr != nil {
		return st.loadErr
	}
	pruneSalesBotState(st, time.Now().Unix())
	if ws.db != nil {
		key := salesBotStateKey(ws.salesScope)
		if !salesBotStateDirty(st, key) {
			return nil // round 11: unchanged — skip the blob rewrite
		}
		if err := ws.db.SetSetting(key, st); err != nil {
			return err
		}
		markSalesBotStateSaved(st, key)
	}
	return nil
}

// --- Telegram update shapes ------------------------------------------------------

type tgUser struct {
	ID           int64  `json:"id"`
	Username     string `json:"username"`
	FirstName    string `json:"first_name"`
	LastName     string `json:"last_name"`
	LanguageCode string `json:"language_code"`
}

type tgChat struct {
	ID   int64  `json:"id"`
	Type string `json:"type"`
}

type tgPhoto struct {
	FileID string `json:"file_id"`
}

type tgDocument struct {
	FileID   string `json:"file_id"`
	MimeType string `json:"mime_type"`
}

type tgMessage struct {
	MessageID int64       `json:"message_id"`
	From      *tgUser     `json:"from"`
	Chat      tgChat      `json:"chat"`
	Text      string      `json:"text"`
	Caption   string      `json:"caption"`
	Photo     []tgPhoto   `json:"photo"`
	Document  *tgDocument `json:"document"`
}

type tgCallback struct {
	ID      string     `json:"id"`
	From    *tgUser    `json:"from"`
	Message *tgMessage `json:"message"`
	Data    string     `json:"data"`
}

type salesBotUpdate struct {
	UpdateID      int64       `json:"update_id"`
	Message       *tgMessage  `json:"message"`
	CallbackQuery *tgCallback `json:"callback_query"`
}

// receiptFileFromMessage extracts a receipt attachment from a
// buyer message (round 59): a photo, or a document whose declared
// MIME type is a PNG/JPEG/WebP image. A non-image document (HTML,
// SVG, PDF, ...) is reported as rejected so the caller re-prompts
// instead of storing it as a receipt — the panel serves receipts
// from its own origin, so a scripted document must never become
// one. The MIME check is only the intake gate; serveSalesReceipt
// re-validates the actual bytes before serving inline.
func receiptFileFromMessage(msg *tgMessage) (fileID, fileKind string, rejected bool) {
	if msg == nil {
		return "", "", false
	}
	if len(msg.Photo) > 0 && msg.Photo[len(msg.Photo)-1].FileID != "" {
		return msg.Photo[len(msg.Photo)-1].FileID, "photo", false
	}
	if msg.Document != nil && msg.Document.FileID != "" {
		switch strings.ToLower(strings.TrimSpace(msg.Document.MimeType)) {
		case "image/png", "image/jpeg", "image/webp":
			return msg.Document.FileID, "document", false
		}
		return "", "", true
	}
	return "", "", false
}

// --- runtime context --------------------------------------------------------------

// salesBotRuntime carries one update's (or one scheduler pass's) working
// set. Callers hold salesBotMu for the whole pass, so state and settings
// mutations are serialised against settings saves and other updates.
type pendingPublicEvent struct {
	event string
	data  map[string]any
}

type salesBotRuntime struct {
	ws    *WebServer
	ctx   context.Context
	bot   salesBotSettings
	cfg   service.SalesBotConfig
	state *salesBotState
	now   int64
	// editChatID/editMsgID name the message a callback came from, so
	// navigation screens edit it in place instead of stacking messages.
	editChatID int64
	editMsgID  int64
	// lastMsgID is the incoming message being handled (0 for
	// callbacks); the shop layer deletes admin messages that carry
	// gateway secrets once they are stored.
	lastMsgID int64
	// panelAdmin marks a web-panel action: order decisions reuse the
	// bot admin path but are attributed to the panel, not Telegram.
	panelAdmin    bool
	autoApproving bool
	// suppressWalletEvent lets the public API emit wallet.charged
	// itself, once, after the state save succeeds.
	suppressWalletEvent bool
	// pendingPublicEvents queues money webhook events
	// (wallet.charged / order.paid) until saveState commits
	// (round 14): walletMove used to emit before the caller saved,
	// so a failed save still announced money that never landed,
	// and a crash between emit and save lost the movement the
	// event described.
	pendingPublicEvents []pendingPublicEvent
	// walletTxnSeen indexes (user|kind|order) ledger entries for
	// walletMove idempotency (round 15), built once per runtime:
	// the old linear scan per credit made a bulk charge O(n^2)
	// in the ledger size. Entries trimmed from the capped ledger
	// stay in the index for this pass, which only strengthens
	// idempotency.
	walletTxnSeen map[string]bool
	// sendQueue collects Telegram sends to flush outside
	// salesBotMu (round 9); nil means send inline.
	sendQueue *[]telegramSendJob
	// nextEffectSection arms the next fresh send with that
	// section's configured message effect (sales_bot_effects.go).
	nextEffectSection string
}

// telegramSendJob is one queued Bot API send.
type telegramSendJob struct {
	token   string
	method  string
	payload map[string]any
}

// telegramSend sends now, or queues for the post-lock flush when
// the pass runs deferred. Queued sends report success: callers
// that branch on a send error (edit-then-send fallback) treat a
// queued edit as shown; a flush failure is logged by the flusher.
func (rt *salesBotRuntime) telegramSend(method string, payload map[string]any) error {
	if rt.sendQueue != nil {
		*rt.sendQueue = append(*rt.sendQueue, telegramSendJob{
			token: rt.bot.Token, method: method, payload: payload,
		})
		return nil
	}
	err := rt.ws.telegramCall(rt.ctx, rt.bot.Token, method, payload, nil)
	if err != nil {
		if _, has := payload["message_effect_id"]; has && effectRefused(err) {
			// Effect explicitly refused (Premium effect, old
			// client, group chat…): the message itself must
			// still land. Timeout/429 never resends: the first
			// attempt may have landed (round 18, Go5).
			retry := map[string]any{}
			for k, v := range payload {
				if k != "message_effect_id" {
					retry[k] = v
				}
			}
			return rt.ws.telegramCall(rt.ctx, rt.bot.Token, method, retry, nil)
		}
	}
	return err
}

// salesBotConfigFor builds the runtime config for the current
// scope: master reads the master setting; a reseller scope derives
// it from the reseller's own bot record so master texts/card/plans
// never leak into a reseller bot (the old swap hid this).
func (ws *WebServer) salesBotConfigFor(bot salesBotSettings) service.SalesBotConfig {
	if ws.salesScope == "" {
		return service.LoadSalesBotConfig(ws.db)
	}
	var cfg service.SalesBotConfig
	if raw, err := json.Marshal(bot); err == nil {
		_ = json.Unmarshal(raw, &cfg)
	}
	return service.FinalizeSalesBotConfig(cfg)
}

func (ws *WebServer) newSalesBotRuntime(ctx context.Context, bot salesBotSettings) *salesBotRuntime {
	return &salesBotRuntime{
		ws: ws, ctx: ctx, bot: bot, sendQueue: ws.salesSendQueue,
		cfg:   ws.salesBotConfigFor(bot),
		state: ws.loadSalesBotState(),
		now:   time.Now().Unix(),
	}
}

func (rt *salesBotRuntime) saveState() error {
	if err := rt.ws.saveSalesBotState(rt.state); err != nil {
		// Keep queued money events: the next successful save in
		// this pass flushes them; a discarded runtime emits none.
		return err
	}
	pending := rt.pendingPublicEvents
	rt.pendingPublicEvents = nil
	// One batched outbox write for the whole flush (round 15).
	rt.ws.emitPublicEvents(pending)
	return nil
}

// queuePublicEvent defers a money webhook event until the state
// carrying the movement commits (see pendingPublicEvents).
func (rt *salesBotRuntime) queuePublicEvent(event string, data map[string]any) {
	rt.pendingPublicEvents = append(rt.pendingPublicEvents, pendingPublicEvent{event, data})
}

// saveBot persists bot settings mutated by a bot command (/setprice etc.)
// so the panel and the bot stay in sync through the one record.
func (rt *salesBotRuntime) saveBot() error {
	migrateBotProfiles(&rt.bot)
	if err := rt.ws.saveSalesBot(rt.bot); err != nil {
		return err
	}
	rt.cfg = rt.ws.salesBotConfigFor(rt.bot)
	return nil
}

func (rt *salesBotRuntime) send(chatID int64, text string, keyboard any) error {
	return rt.sendMode(chatID, text, keyboard, false)
}

// sendHTML sends one of the designed HTML cards. Dynamic values in the
// text must already be escaped with sbEsc by the caller.
func (rt *salesBotRuntime) sendHTML(chatID int64, text string, keyboard any) error {
	return rt.sendMode(chatID, text, keyboard, true)
}

func (rt *salesBotRuntime) sendMode(chatID int64, text string, keyboard any, htmlMode bool) error {
	payload := map[string]any{"chat_id": chatID, "text": sbTruncateRunes(sbScrubBuyerText(text), 4096)}
	if htmlMode {
		payload["parse_mode"] = "HTML"
		payload["link_preview_options"] = map[string]any{"is_disabled": true}
	}
	if keyboard != nil {
		payload["reply_markup"] = keyboard
	}
	if rt.nextEffectSection != "" {
		section := rt.nextEffectSection
		rt.nextEffectSection = ""
		if id := rt.shop().effectIDFor(section); id != "" {
			payload["message_effect_id"] = id
		}
	}
	return rt.telegramSend("sendMessage", payload)
}

func (rt *salesBotRuntime) sendMedia(chatID int64, kind, fileID, caption string) error {
	method, field := "sendPhoto", "photo"
	if kind == "document" {
		method, field = "sendDocument", "document"
	}
	return rt.telegramSend(method, map[string]any{
		"chat_id": chatID, field: fileID, "caption": sbTruncateRunes(sbScrubBuyerText(caption), 1024),
	})
}

func (rt *salesBotRuntime) answerCallback(id, text string) {
	_ = rt.telegramSend("answerCallbackQuery",
		map[string]any{"callback_query_id": id, "text": sbScrubBuyerText(text)})
}

func (rt *salesBotRuntime) editMessageMode(chatID, messageID int64, text string, keyboard any, htmlMode bool) error {
	payload := map[string]any{
		"chat_id": chatID, "message_id": messageID,
		"text": sbTruncateRunes(sbScrubBuyerText(text), 4096),
	}
	if htmlMode {
		payload["parse_mode"] = "HTML"
		payload["link_preview_options"] = map[string]any{"is_disabled": true}
	}
	if keyboard != nil {
		payload["reply_markup"] = keyboard
	}
	return rt.telegramSend("editMessageText", payload)
}

func (rt *salesBotRuntime) editMessage(chatID, messageID int64, text string) {
	_ = rt.editMessageMode(chatID, messageID, text, nil, false)
}

// presentHTML shows a navigation screen: it edits the message the
// tapped button belonged to, and only sends a fresh message when
// there is nothing to edit (command entry) or Telegram refuses the
// edit (message too old / already identical is treated as shown).
func (rt *salesBotRuntime) presentHTML(chatID int64, text string, keyboard any) {
	if rt.editMsgID != 0 && rt.editChatID == chatID {
		err := rt.editMessageMode(chatID, rt.editMsgID, text, keyboard, true)
		if err == nil || strings.Contains(strings.ToLower(err.Error()), "not modified") {
			// Edits carry no message effect; drop the arm so a
			// later unrelated send does not inherit it.
			rt.nextEffectSection = ""
			return
		}
		rt.editMsgID = 0 // stale message: fall through to a fresh send
	}
	_ = rt.sendHTML(chatID, text, keyboard)
}

func (rt *salesBotRuntime) deleteMessage(chatID, messageID int64) {
	_ = rt.telegramSend("deleteMessage",
		map[string]any{"chat_id": chatID, "message_id": messageID})
}

func inlineKeyboard(rows ...[]map[string]any) map[string]any {
	return map[string]any{"inline_keyboard": rows}
}

func kbButton(text, data string) map[string]any {
	return map[string]any{"text": text, "callback_data": data}
}

// kbCopyButton is Telegram's native copy-to-clipboard glass button.
func kbCopyButton(text, copyText string) map[string]any {
	return map[string]any{"text": text, "copy_text": map[string]any{"text": copyText}}
}

func kbURLButton(text, url string) map[string]any {
	return map[string]any{"text": text, "url": url}
}

// backCancelRow / mainRow are the shared navigation footers.
func sbBackCancelRow(lang, backData string) []map[string]any {
	return []map[string]any{kbButton(sbTr(lang, "back"), backData), kbButton(sbTr(lang, "cancel"), "cancel")}
}

func sbMainRow(lang string) []map[string]any {
	return []map[string]any{kbButton(sbTr(lang, "main_menu"), "menu:main")}
}

// --- config helpers -----------------------------------------------------------------

func (rt *salesBotRuntime) rulesFA() string {
	if strings.TrimSpace(rt.cfg.RulesFA) != "" {
		return rt.cfg.RulesFA
	}
	return defaultSalesBotRulesFA
}

func (rt *salesBotRuntime) rulesEN() string {
	if strings.TrimSpace(rt.cfg.RulesEN) != "" {
		return rt.cfg.RulesEN
	}
	return defaultSalesBotRulesEN
}

// rulesVersion fingerprints the effective rules text: editing the rules in
// the panel re-gates every user until they accept the new text.
func (rt *salesBotRuntime) rulesVersion() string {
	sum := sha256.Sum256([]byte(rt.rulesFA() + "\n" + rt.rulesEN()))
	return hex.EncodeToString(sum[:])[:16]
}

func (rt *salesBotRuntime) contactUsername() string {
	c := strings.TrimSpace(rt.cfg.RenewalContact)
	if c == "" {
		c = service.DefaultRenewalContact
	}
	if !strings.HasPrefix(c, "@") {
		c = "@" + c
	}
	return c
}

func (rt *salesBotRuntime) contactLine(lang string) string {
	if lang == "fa" {
		return "پشتیبانی: " + rt.contactUsername()
	}
	return "Support: " + rt.contactUsername()
}

func (rt *salesBotRuntime) withContact(text, lang string) string {
	if strings.Contains(strings.ToLower(text), strings.ToLower(rt.contactUsername())) {
		return text
	}
	if text == "" {
		return rt.contactLine(lang)
	}
	return text + "\n" + rt.contactLine(lang)
}

func (rt *salesBotRuntime) supportText(lang string) string {
	text := rt.cfg.SupportEN
	if lang == "fa" {
		text = rt.cfg.SupportFA
	}
	if strings.TrimSpace(text) == "" {
		text = sbTr(lang, "support_default")
	}
	return rt.withContact(text, lang)
}

// managerChatID is the one connected Telegram manager (0 = none yet).
func (rt *salesBotRuntime) managerChatID() int64 {
	id, _ := strconv.ParseInt(strings.TrimSpace(rt.bot.AdminID), 10, 64)
	return id
}

// destinationChatID: advanced override if set, else the manager.
// kind: alert | renewal | orders.
func (rt *salesBotRuntime) destinationChatID(kind string) int64 {
	override := ""
	switch kind {
	case "alert":
		override = rt.cfg.AlertTelegramID
	case "renewal":
		override = rt.cfg.RenewalTelegramID
	case "orders":
		override = rt.cfg.OrderTelegramID
	}
	if id, err := strconv.ParseInt(strings.TrimSpace(override), 10, 64); err == nil && id != 0 {
		return id
	}
	return rt.managerChatID()
}

func (rt *salesBotRuntime) isAdmin(userID int64) bool {
	if rt.panelAdmin {
		return true
	}
	if userID == 0 {
		return false
	}
	if userID == rt.managerChatID() || userID == rt.destinationChatID("orders") {
		return true
	}
	for _, id := range rt.shop().ExtraAdmins {
		if id == userID {
			return true
		}
	}
	return false
}

// isMainAdmin: backup and admin management stay with the connected
// manager even when extra admins are configured.
func (rt *salesBotRuntime) isMainAdmin(userID int64) bool {
	return rt.panelAdmin || (userID != 0 && userID == rt.managerChatID())
}

// Round 57: isMainAdmin existed but nothing called it, so an
// extra admin (operator for orders/tickets) could run every
// owner action from the bot buttons: adm:alert:here rewrote
// the manager chat to their own (full takeover), the card
// number and gateway credentials could be redirected to
// their own accounts, wallets adjusted, gift codes minted,
// prices/commission changed, broadcast and backup run. The
// Python panel already gates exactly this set to the
// primary admin; mirror it here. Extra admins keep orders,
// tickets, support replies and read-only views.
func mainAdminOnlyCallback(data string) bool {
	for _, prefix := range []string{
		"adm:gw:", "adm:gwtoggle:", "adm:gwfield:",
		"adm:coupon", "adm:panelproduct:",
		"adm:edit:card", "adm:edit:price:", "adm:edit:contact",
		"adm:alert:", "adm:block:", "adm:unblock:",
	} {
		if strings.HasPrefix(data, prefix) {
			return true
		}
	}
	switch data {
	case "adm:reminders", "adm:broadcast", "adm:broadcast:send",
		"adm:backup", "adm:backup:go", "adm:coupons",
		"adm:commission", "adm:paneloffer", "adm:wallettoggle",
		"adm:walletadj":
		return true
	}
	return false
}

func mainAdminOnlyInputKind(kind string) bool {
	switch kind {
	case "reply", "ticket_reply":
		return false
	}
	// Every other typed admin flow mutates money, prices,
	// destinations or the catalogue (card, price, contact,
	// broadcast, gw_field, coupon_*, commission,
	// panel_offer_*, wallet_adj_*).
	return kind != ""
}

func (rt *salesBotRuntime) refuseExtraAdmin(chatID int64, lang string) {
	rt.admResult(chatID, lang, admText(lang,
		"🔒 فقط ادمین اصلی می‌تواند این کار را انجام دهد.",
		"🔒 Only the main admin can do this."), "adm:home")
}

func (rt *salesBotRuntime) decidedBy(adminID int64) string {
	if rt.panelAdmin {
		return "panel"
	}
	return fmt.Sprintf("telegram:%d", adminID)
}

// alertTargets are the numeric chats that receive order/support
// notices: the order approver and the alert destination, which are
// both the manager unless an advanced override points elsewhere.
func (rt *salesBotRuntime) alertTargets() []int64 {
	var out []int64
	for _, id := range append([]int64{rt.destinationChatID("orders"), rt.destinationChatID("alert")}, rt.shop().ExtraAdmins...) {
		if id == 0 {
			continue
		}
		seen := false
		for _, v := range out {
			if v == id {
				seen = true
			}
		}
		if !seen {
			out = append(out, id)
		}
	}
	return out
}

// alertChatID is the renewal-copy destination (manager by default).
func (rt *salesBotRuntime) alertChatID() int64 {
	return rt.destinationChatID("renewal")
}

// enabledPlans are the sellable plans: enabled in the catalogue and
// inside the profiles this shop is allowed to sell.
func (rt *salesBotRuntime) enabledPlans() []service.SalesPlan {
	allowed, _ := rt.ws.allowedPlans()
	// Round 78: a reseller scope sells only inside ITS allowed
	// set (nil legacy = gaming, explicit [] = nothing), exactly
	// like trialTerms. The master set alone let a reseller whose
	// plans the admin cleared keep selling its own catalogue
	// until provisioning refused after payment.
	if rt.ws.salesScope != "" && rt.ws.db != nil {
		if reseller, err := rt.ws.db.GetReseller(rt.ws.salesScope); err == nil && reseller != nil {
			allowed = rt.ws.resellerAllowedPlans(reseller)
		} else {
			allowed = []string{}
		}
	}
	var out []service.SalesPlan
	for _, p := range rt.cfg.Plans {
		// Legacy social/combined catalogue entries sell as gaming;
		// unknown profiles never sell.
		if matcher.NormalizePlan(p.ProfilePlan) == "" {
			continue
		}
		p.ProfilePlan = matcher.PlanGaming
		if !sbValidPlan(p) {
			continue
		}
		ok := false
		for _, a := range allowed {
			if a == p.ProfilePlan {
				ok = true
			}
		}
		if !ok {
			continue
		}
		out = append(out, p)
	}
	return out
}

func (rt *salesBotRuntime) planByID(id string) (service.SalesPlan, bool) {
	for _, p := range rt.enabledPlans() {
		if p.ID == id {
			return p, true
		}
	}
	return service.SalesPlan{}, false
}

func sbValidPlan(p service.SalesPlan) bool {
	return p.Enabled && p.Price > 0 && p.Price <= 1000000000000 && p.Days >= 0 && p.Days <= 3650 && p.Months >= 0 && p.Months <= 120 && p.TrafficGB >= 0 && p.TrafficGB <= 1000000000
}

func sbValidCard(card string) bool {
	digits := strings.NewReplacer("-", "", " ", "").Replace(strings.TrimSpace(card))
	if len(digits) < 16 || len(digits) > 19 {
		return false
	}
	for _, r := range digits {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func sbPlanLabel(p service.SalesPlan, lang string) string {
	if lang == "fa" && p.LabelFA != "" {
		return p.LabelFA
	}
	if lang == "en" && p.LabelEN != "" {
		return p.LabelEN
	}
	if p.Name != "" {
		return p.Name
	}
	return sbProfileLabel(p.ProfilePlan, lang)
}

// sbPlanButton is the compact variant label: duration · volume · price.
func sbPlanButton(p service.SalesPlan, lang string) string {
	return fmt.Sprintf("%s · %s · %s", sbDurationText(p.Months, p.Days, lang),
		sbQuotaText(p.TrafficGB, lang), sbFormatPrice(p.Price, lang))
}

// sbPlanLine is one variant card line inside the duration/volume step.
func sbPlanLine(p service.SalesPlan, lang string) string {
	label := sbPlanLabel(p, lang)
	if label == sbProfileLabel(p.ProfilePlan, lang) {
		return sbPlanButton(p, lang)
	}
	return sbEsc(label) + " — " + sbPlanButton(p, lang)
}

// planProfiles is gaming only: the bot never offers a social/combined
// profile step. Legacy plans already migrated to gaming in
// enabledPlans, so this is ["gaming"] whenever anything is sellable.
func (rt *salesBotRuntime) planProfiles() []string {
	if len(rt.enabledPlans()) == 0 {
		return nil
	}
	return []string{matcher.PlanGaming}
}

func (rt *salesBotRuntime) plansForProfile(profile string) []service.SalesPlan {
	// Old profile:social / rprofile:combined buttons land on gaming.
	profile = sbGamingProfile(profile)
	var out []service.SalesPlan
	for _, p := range rt.enabledPlans() {
		if p.ProfilePlan == profile {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Days != out[j].Days {
			return out[i].Days < out[j].Days
		}
		if out[i].TrafficGB != out[j].TrafficGB {
			return out[i].TrafficGB < out[j].TrafficGB
		}
		return out[i].Price < out[j].Price
	})
	return out
}

func sbMinPrice(plans []service.SalesPlan) int64 {
	min := plans[0].Price
	for _, p := range plans[1:] {
		if p.Price < min {
			min = p.Price
		}
	}
	return min
}

// --- users, rules gate, menus -------------------------------------------------------

func (rt *salesBotRuntime) user(tg *tgUser) *salesBotUser {
	key := strconv.FormatInt(tg.ID, 10)
	u, ok := rt.state.Users[key]
	if !ok {
		lang := "en"
		if strings.HasPrefix(strings.ToLower(tg.LanguageCode), "fa") {
			lang = "fa"
		}
		u = &salesBotUser{ID: tg.ID, Lang: lang, FirstSeenAt: rt.now}
		rt.state.Users[key] = u
	}
	if tg.Username != "" {
		u.Username = tg.Username
	}
	if u.Lang != "fa" && u.Lang != "en" {
		u.Lang = "en"
	}
	u.UpdatedAt = rt.now
	return u
}

func (rt *salesBotRuntime) langOf(userID int64) string {
	if u, ok := rt.state.Users[strconv.FormatInt(userID, 10)]; ok && u.Lang == "fa" {
		return "fa"
	}
	return "en"
}

func (rt *salesBotRuntime) rulesAccepted(u *salesBotUser) bool {
	if !rt.featureOn("rules") {
		return true
	}
	return u.RulesAcceptedAt > 0 && u.RulesVersion == rt.rulesVersion()
}

func (rt *salesBotRuntime) brandLine() string {
	if brand := strings.TrimSpace(rt.cfg.BrandName); brand != "" {
		return "<b>" + sbEsc(brand) + "</b>\n\n"
	}
	return ""
}

func (rt *salesBotRuntime) showRules(chatID int64, lang string) {
	other, otherLabel := "fa", "🇮🇷 فارسی"
	rules := rt.rulesEN()
	if lang == "fa" {
		other, otherLabel = "en", "🇬🇧 English"
		rules = rt.rulesFA()
	}
	// Operator-written rules are plain text; the built-in defaults
	// already carry their HTML title. Escape only the custom ones.
	if (lang == "fa" && strings.TrimSpace(rt.cfg.RulesFA) != service.DefaultRulesFA) ||
		(lang != "fa" && strings.TrimSpace(rt.cfg.RulesEN) != service.DefaultRulesEN) {
		rules = sbEsc(rules)
	}
	rt.presentHTML(chatID, rt.brandLine()+rules, inlineKeyboard(
		[]map[string]any{kbButton(sbTr(lang, "accept"), "rules:accept")},
		[]map[string]any{kbButton(otherLabel, "lang:"+other)},
	))
}

// menuItemButton builds one main-menu entry; ok=false hides it.
// Keys are the web panel's keyboard-layout items.
func (rt *salesBotRuntime) menuItemButton(key, lang string, userID int64) (map[string]any, bool) {
	other := "fa"
	if lang == "fa" {
		other = "en"
	}
	var btn map[string]any
	switch key {
	case "buy":
		if !rt.ws.dnsSellEnabled() {
			return nil, false
		}
		btn = kbButton(sbTr(lang, "menu_buy"), "menu:buy")
	case "mysubs":
		if !rt.ws.dnsSellEnabled() {
			return nil, false
		}
		btn = kbButton(sbTr(lang, "menu_subs"), "menu:subs")
	case "trial":
		if !rt.ws.dnsSellEnabled() || !rt.cfg.TrialEnabled || !rt.featureOn("trial") {
			return nil, false
		}
		btn = kbButton(sbTr(lang, "menu_trial"), "menu:trial")
	case "panel":
		if !rt.ws.panelSellEnabled() {
			return nil, false
		}
		btn = kbButton(shopText(lang, "🖥 پنل من / خرید پنل", "🖥 My panel / Buy panel"), "menu:panel")
	case "wallet":
		if !rt.featureOn("wallet") {
			return nil, false
		}
		btn = kbButton(sbTr(lang, "menu_wallet"), "menu:wallet")
	case "referral":
		if !rt.featureOn("referral") {
			return nil, false
		}
		btn = kbButton(sbTr(lang, "menu_referral"), "menu:referral")
	case "miniapp":
		appURL := rt.miniAppURL()
		if appURL == "" || !rt.featureOn("miniapp") || !shopBool(rt.shop().MiniAppOn, true) {
			return nil, false
		}
		label := strings.TrimSpace(rt.shop().MiniAppText)
		if label == "" {
			label = sbTr(lang, "menu_miniapp")
		}
		btn = map[string]any{"text": label, "web_app": map[string]any{"url": appURL}}
	case "support":
		if !rt.featureOn("support") {
			return nil, false
		}
		btn = kbButton(sbTr(lang, "menu_support"), "menu:support")
	case "servers":
		btn = kbButton(shopText(lang, "🖥 وضعیت سرورها", "🖥 Server status"), "menu:servers")
	case "faq":
		btn = kbButton(sbTr(lang, "menu_faq"), "menu:faq")
	case "education":
		btn = kbButton(shopText(lang, "📚 آموزش و راهنما", "📚 Guides"), "menu:education")
	case "trust":
		shop := rt.shop()
		if !shop.TrustEnabled || !shopBool(shop.TrustShowButton, true) {
			return nil, false
		}
		link := strings.TrimSpace(shop.TrustLink)
		if link == "" && shop.TrustChat != "" {
			link = "https://t.me/" + strings.TrimPrefix(strings.TrimSpace(shop.TrustChat), "@")
		}
		if link == "" {
			return nil, false
		}
		title := shop.TrustTitle
		if title == "" {
			title = shopText(lang, "✅ کانال اعتماد", "✅ Trust channel")
		}
		btn = kbURLButton(title, link)
	case "donate":
		link := strings.TrimSpace(rt.shop().DonateURL)
		if link == "" {
			return nil, false
		}
		btn = kbURLButton(shopText(lang, "❤️ حمایت مالی", "❤️ Donate"), link)
	case "language":
		btn = kbButton(sbTr(lang, "menu_lang"), "lang:"+other)
	case "admin":
		if !rt.isAdmin(userID) {
			return nil, false
		}
		btn = kbButton(sbTr(lang, "menu_admin"), "menu:admin")
	default:
		return nil, false
	}
	// Button colour: per-item style wins over the global style.
	style := rt.shop().ButtonStyles[key]
	if style == "" {
		style = rt.shop().ButtonStyle
	}
	switch style {
	case "primary", "success", "danger":
		btn["style"] = style
	}
	return btn, true
}

var defaultMenuOrder = []string{"buy", "mysubs", "trial", "panel", "servers", "wallet", "referral", "miniapp", "support", "faq", "language", "admin"}

// mainMenuKeyboard is the subscription-section keyboard (the
// default section); showSectionMenu renders either section.
func (rt *salesBotRuntime) mainMenuKeyboard(lang string, userID int64) map[string]any {
	section := menuSectionDNS
	if rt.ws.panelSellEnabled() && !rt.ws.dnsSellEnabled() {
		section = menuSectionPanel
	}
	return rt.sectionKeyboard(lang, userID, section)
}

func (rt *salesBotRuntime) showMenu(chatID int64, lang string, userID int64, intro string) {
	u := rt.state.Users[strconv.FormatInt(userID, 10)]
	rt.showSectionMenu(chatID, lang, userID, rt.menuSectionOf(u), intro)
}

// showProfiles is step 1 of buying/renewing: one readable card per
// sellable profile (icon, short use, starting price), glass select
// buttons, back/cancel. Only allowed, enabled profiles appear.
func (rt *salesBotRuntime) showProfiles(chatID int64, lang, mode string) {
	rt.markEffect("buy_dns")
	if rt.salesPaused(false) && !rt.isAdmin(chatID) {
		rt.showPaused(chatID, lang)
		return
	}
	if rt.ws.ownNodeMissing() {
		rt.presentHTML(chatID, ownNodeWarningText(lang), inlineKeyboard(sbMainRow(lang)))
		return
	}
	if mode == "buy" && !rt.joinGateOK(chatID, lang, chatID, "menu:buy") {
		return
	}
	profiles := rt.planProfiles()
	if len(profiles) == 0 {
		rt.presentHTML(chatID, sbTr(lang, "no_plans"), inlineKeyboard(sbMainRow(lang)))
		return
	}
	prefix := "profile:"
	titleKey := "pick_profile"
	if mode == "renewal" {
		prefix = "rprofile:"
		titleKey = "renew_profile_pick"
	}
	introKey := "buy_intro"
	if mode == "renewal" {
		introKey = "renew_intro"
	}
	lines := []string{rt.introLine(introKey) + sbTr(lang, titleKey), ""}
	if mode == "buy" {
		// Buyer-facing buy page: aggregate server status only
		// («سرورها: آنلاین/آفلاین», never names or topology), then
		// the buying guide, then the packages.
		lines = append(lines, rt.serverStatusStateLine(lang), "",
			sbTr(lang, "buy_guide"), "", sbTr(lang, "buy_packages"), "")
	}
	rows := make([][]map[string]any, 0, len(profiles)+1)
	for _, profile := range profiles {
		plans := rt.plansForProfile(profile)
		cheapest := plans[0]
		for _, p := range plans {
			if p.Price < cheapest.Price {
				cheapest = p
			}
		}
		priceLine := fmt.Sprintf("%s · %s", fmt.Sprintf(sbTr(lang, "from_price"), sbFormatPrice(sbMinPrice(plans), lang)),
			fmt.Sprintf(sbTr(lang, "options"), len(plans)))
		if monthly := sbMonthlyEquivalent(cheapest.Price, cheapest.Days); monthly > 0 {
			priceLine += " · " + fmt.Sprintf(sbTr(lang, "per_month"), sbFormatPrice(monthly, lang))
		}
		lines = append(lines,
			fmt.Sprintf("%s <b>%s</b>", sbProfileIcon(profile), sbEsc(sbProfileLabel(profile, lang))),
			sbEsc(sbProfileDesc(profile, lang)),
			priceLine,
			"")
		rows = append(rows, []map[string]any{kbButton(
			sbProfileIcon(profile)+" "+shopText(lang,
				"اشتراک "+sbProfileLabel(profile, lang)+" — انتخاب بسته",
				sbProfileLabel(profile, lang)+" subscription — choose a package"),
			prefix+profile)})
	}
	rows = append(rows, sbBackCancelRow(lang, "menu:main"))
	rt.presentHTML(chatID, strings.Join(lines, "\n"), inlineKeyboard(rows...))
}

// showVariants is step 2: duration/volume options for the chosen
// profile, with the previous selection summarised on top.
func (rt *salesBotRuntime) showVariants(chatID int64, lang, mode, profile string) {
	rt.markEffect("buy_dns")
	profile = sbGamingProfile(profile)
	plans := rt.plansForProfile(profile)
	if len(plans) == 0 {
		rt.presentHTML(chatID, sbTr(lang, "plan_unavailable"), inlineKeyboard(sbMainRow(lang)))
		return
	}
	prefix := "plan:"
	backData := "menu:buy"
	if mode == "renewal" {
		prefix = "renewplan:"
		backData = "menu:renewprofiles"
	}
	lines := []string{
		fmt.Sprintf("%s %s: <b>%s</b>", sbProfileIcon(profile),
			sbTr(lang, "selected"), sbEsc(sbProfileLabel(profile, lang))),
		sbEsc(sbProfileDesc(profile, lang)), "",
		sbTr(lang, "pick_variant"), "",
	}
	rows := make([][]map[string]any, 0, len(plans)+1)
	for _, p := range plans {
		lines = append(lines, "• "+sbPlanLine(p, lang))
		extra := sbTr(lang, "validity_start")
		if monthly := sbMonthlyEquivalent(p.Price, p.Days); monthly > 0 {
			extra = fmt.Sprintf(sbTr(lang, "per_month"), sbFormatPrice(monthly, lang)) + " · " + extra
		}
		lines = append(lines, "  "+extra)
		rows = append(rows, []map[string]any{kbButton(sbPlanButton(p, lang), prefix+p.ID)})
	}
	rows = append(rows, sbBackCancelRow(lang, backData))
	rt.presentHTML(chatID, strings.Join(lines, "\n"), inlineKeyboard(rows...))
}

// showPlans kept as the entry name older call sites use.
func (rt *salesBotRuntime) showPlans(chatID int64, lang, mode string) {
	rt.showProfiles(chatID, lang, mode)
}

func (u *salesBotUser) clearSession() {
	u.SessionState = ""
	u.Session = salesBotSession{}
}

const salesBotSessionTTL = 30 * 60

func (rt *salesBotRuntime) touchSession(u *salesBotUser) {
	u.Session.ExpiresAt = rt.now + salesBotSessionTTL
}

func (rt *salesBotRuntime) sessionExpired(u *salesBotUser) bool {
	return u.SessionState != "" && u.Session.ExpiresAt > 0 && rt.now > u.Session.ExpiresAt
}

func (rt *salesBotRuntime) isBlocked(userID int64) bool {
	return rt.state.BlockedUsers[strconv.FormatInt(userID, 10)]
}

// --- update entry point ---------------------------------------------------------------

// processSalesBotUpdate handles one authenticated update. The caller holds
// salesBotMu. State is saved at the end (and at the points where a claim
// must be durable before provisioning, via saveState).
func (ws *WebServer) processSalesBotUpdate(ctx context.Context, bot salesBotSettings, update salesBotUpdate) {
	rt := ws.newSalesBotRuntime(ctx, bot)
	if rt.state.loadErr != nil {
		return // never process (or save) over an unreadable state
	}
	// Dedupe redelivered updates before any side effect, but mark
	// processed only AFTER handling: marking first meant a crash
	// mid-order replayed into the dedupe and the order was lost.
	if update.UpdateID != 0 {
		for _, id := range rt.state.Processed {
			if id == update.UpdateID {
				return
			}
		}
	}
	defer func() {
		if update.UpdateID != 0 {
			rt.state.Processed = append(rt.state.Processed, update.UpdateID)
			if len(rt.state.Processed) > 500 {
				rt.state.Processed = rt.state.Processed[len(rt.state.Processed)-500:]
			}
		}
		rt.saveState()
	}()

	switch {
	case update.CallbackQuery != nil:
		rt.handleCallback(update.CallbackQuery)
	case update.Message != nil:
		rt.handleMessage(update.Message)
	}
}

func sbCommand(text string) string {
	fields := strings.Fields(text)
	if len(fields) == 0 {
		return ""
	}
	return strings.ToLower(strings.SplitN(fields[0], "@", 2)[0])
}

func (rt *salesBotRuntime) handleMessage(msg *tgMessage) {
	if msg.From == nil || msg.Chat.ID == 0 {
		return
	}
	chatID, userID := msg.Chat.ID, msg.From.ID
	rt.lastMsgID = msg.MessageID
	private := msg.Chat.Type == "" || msg.Chat.Type == "private"
	if !private {
		// Group messages are not processed at all: no user record,
		// no new-user notify, no antispam hit, no reaction.
		lang := "en"
		if existing := rt.state.Users[strconv.FormatInt(userID, 10)]; existing != nil && existing.Lang != "" {
			lang = existing.Lang
		} else if strings.HasPrefix(strings.ToLower(msg.From.LanguageCode), "fa") {
			lang = "fa"
		}
		_ = rt.send(chatID, sbTr(lang, "private_only"), nil)
		return
	}
	isNew := rt.state.Users[strconv.FormatInt(userID, 10)] == nil
	u := rt.user(msg.From)
	if isNew {
		rt.notifyNewUser(u)
	}
	lang := u.Lang
	if rt.antispamBlocked(userID) {
		return
	}
	text := strings.TrimSpace(msg.Text)
	command := sbCommand(text)
	if rt.isBlocked(userID) && !rt.isAdmin(userID) {
		_ = rt.send(chatID, sbTr(lang, "blocked"), nil)
		return
	}
	// Reaction after the blocked gate, on the section the
	// message belongs to (round 18, Go6).
	rt.react(chatID, msg.MessageID, userID, reactionSectionForCommand(command))
	if rt.sessionExpired(u) {
		u.clearSession()
	}

	// Alert-chat registration works before the rules gate: the contact
	// account only has to /start the bot once for its numeric chat_id to
	// be stored as the alert/renewal recipient.
	if command == "/connect_admin" || command == "/connectadmin" {
		if !private {
			_ = rt.send(chatID, "⛔ ثبت چت هشدار فقط در چت خصوصی با ربات ممکن است.", nil)
			return
		}
		rt.handleConnectAdmin(chatID, msg.From, text, lang)
		return
	}
	if command == "/start" && private && rt.isContactUser(msg.From) {
		rt.registerManagerChat(chatID, msg.From.Username)
	}
	if command == "/start" {
		// Deep-link payload: /start ref_<code> records the referrer
		// for a brand-new buyer (see sales_shop.go).
		if fields := strings.Fields(text); len(fields) > 1 {
			rt.applyReferralPayload(u, fields[1])
		}
	}

	if command == "/rules" {
		u.clearSession()
		rt.showRules(chatID, lang)
		return
	}
	if command == "/language" || command == "/lang" {
		newLang := "fa"
		if lang == "fa" {
			newLang = "en"
		}
		for _, f := range strings.Fields(text) {
			if f == "fa" || f == "فارسی" {
				newLang = "fa"
			} else if f == "en" {
				newLang = "en"
			}
		}
		u.Lang = newLang
		u.clearSession()
		if rt.rulesAccepted(u) {
			rt.showMenu(chatID, newLang, userID, "")
		} else {
			rt.showRules(chatID, newLang)
		}
		return
	}
	if rt.isAdmin(userID) {
		switch {
		case u.SessionState == "adm_input":
			// A typed step of an admin flow (reply/broadcast/…)
			// is management, not a buyer flow.
		default:
			switch command {
			case "/reply", "/broadcast", "/setprice", "/setcard", "/connectcode", "/setalert", "/setcontact", "/block", "/unblock", "/admin", "/sync", "/backup", "/cancel", "/shop":
				// handled below without the buyer rules gate
			default:
				if !rt.rulesAccepted(u) {
					rt.showRules(chatID, lang)
					return
				}
			}
		}
	} else if !rt.rulesAccepted(u) {
		rt.showRules(chatID, lang)
		return
	}

	switch command {
	case "/start", "/menu":
		u.clearSession()
		rt.showMenu(chatID, lang, userID, "")
		return
	case "/help":
		rt.presentHTML(chatID, sbTr(lang, "help")+"\n\n"+sbEsc(rt.contactLine(lang)),
			inlineKeyboard(sbMainRow(lang)))
		return
	case "/cancel":
		u.clearSession()
		rt.presentHTML(chatID, sbTr(lang, "cancelled"), inlineKeyboard(sbMainRow(lang)))
		return
	case "/buy":
		rt.showProfiles(chatID, lang, "buy")
		return
	case "/support":
		rt.showSupport(chatID, lang, u)
		return
	case "/faq":
		rt.showSectionFAQ(chatID, lang, rt.menuSectionOf(u))
		return
	case "/myorders":
		rt.showOrders(chatID, lang, userID)
		return
	case "/wallet":
		if !rt.featureOn("wallet") {
			rt.presentHTML(chatID, shopText(lang, "این بخش در حال حاضر غیرفعال است.", "This section is currently disabled."), inlineKeyboard(sbMainRow(lang)))
			return
		}
		rt.showWallet(chatID, lang, u)
		return
	case "/referral":
		if !rt.featureOn("referral") {
			rt.presentHTML(chatID, shopText(lang, "این بخش در حال حاضر غیرفعال است.", "This section is currently disabled."), inlineKeyboard(sbMainRow(lang)))
			return
		}
		rt.showReferral(chatID, lang, u)
		return
	case "/tickets":
		if !rt.featureOn("tickets") {
			rt.presentHTML(chatID, shopText(lang, "این بخش در حال حاضر غیرفعال است.", "This section is currently disabled."), inlineKeyboard(sbMainRow(lang)))
			return
		}
		rt.showTickets(chatID, lang, u)
		return
	case "/shop":
		if rt.adminOnly(chatID, lang, userID) {
			rt.admShowShop(chatID, lang)
		}
		return
	case "/mysubs", "/status":
		rt.showSubscriptions(chatID, lang, userID)
		return
	case "/admin":
		rt.showAdmin(chatID, lang, userID)
		return
	case "/sync":
		if rt.adminOnly(chatID, lang, userID) {
			rt.admResult(chatID, lang, admText(lang,
				fmt.Sprintf("✅ <b>تنظیمات و پلن‌ها همگام‌اند.</b> پلن‌های فعال: %d", len(rt.enabledPlans())),
				fmt.Sprintf("✅ <b>Settings and plans are in sync.</b> Active plans: %d", len(rt.enabledPlans()))),
				"adm:settings")
		}
		return
	case "/backup":
		if rt.ws.salesScope == "" && rt.adminOnly(chatID, lang, userID) && rt.isMainAdmin(userID) {
			rt.admShowBackup(chatID, lang)
		}
		return
	case "/reply":
		if rt.adminOnly(chatID, lang, userID) {
			rt.adminReply(chatID, text, userID, lang)
		}
		return
	case "/broadcast":
		if rt.adminOnly(chatID, lang, userID) && rt.isMainAdmin(userID) {
			rt.adminBroadcast(chatID, text, lang, u)
		}
		return
	case "/setprice":
		if rt.adminOnly(chatID, lang, userID) && rt.isMainAdmin(userID) {
			rt.adminSetPrice(chatID, text, lang)
		}
		return
	case "/setcard":
		if rt.adminOnly(chatID, lang, userID) && rt.isMainAdmin(userID) {
			fields := strings.Fields(text)
			if len(fields) < 2 || !sbValidCard(fields[1]) {
				rt.adminAction(chatID, lang, userID, "adm:edit:card")
				return
			}
			holder := ""
			if len(fields) > 2 {
				holder = strings.Join(fields[2:], " ")
			}
			prevCard, prevHolder := rt.bot.CardNumber, rt.bot.CardHolder
			rt.bot.CardNumber = sbGroupedCard(fields[1])
			rt.bot.CardHolder = holder
			if err := rt.saveBot(); err != nil {
				rt.bot.CardNumber, rt.bot.CardHolder = prevCard, prevHolder
				rt.admShowSettings(chatID, lang, admText(lang,
					"⚠️ ذخیرهٔ کارت انجام نشد؛ کارت قبلی ماند. دوباره تلاش کنید.",
					"⚠️ The card could not be saved; the old card stands. Please try again."))
				return
			}
			rt.admShowSettings(chatID, lang, admText(lang,
				"✅ کارت‌به‌کارت به‌روز شد.", "✅ Card-to-card updated."))
		}
		return
	case "/block", "/unblock":
		if rt.adminOnly(chatID, lang, userID) && rt.isMainAdmin(userID) {
			fields := strings.Fields(text)
			if len(fields) < 2 {
				rt.admShowUsers(chatID, lang)
				return
			}
			// Shortcut still lands on the confirm card for blocking.
			action := "adm:unblock:"
			if command == "/block" {
				action = "adm:block:"
			}
			rt.admBlockAction(chatID, lang, action+fields[1])
		}
		return
	case "/connectcode":
		if rt.adminOnly(chatID, lang, userID) && rt.isMainAdmin(userID) {
			rt.adminAction(chatID, lang, userID, "adm:alert:code")
		}
		return
	case "/setalert", "/setcontact":
		if rt.adminOnly(chatID, lang, userID) && rt.isMainAdmin(userID) {
			rt.adminSetAlert(chatID, msg.From, text, command, lang)
		}
		return
	}

	switch u.SessionState {
	case "awaiting_coupon", "awaiting_gift", "awaiting_topup_amount", "awaiting_transfer",
		"awaiting_topup_receipt", "awaiting_ticket", "awaiting_ticket_reply":
		rt.shopSessionMessage(chatID, lang, u, msg, text)
		return
	case "adm_input":
		if rt.isAdmin(userID) {
			body := text
			if body == "" {
				body = strings.TrimSpace(msg.Caption)
			}
			rt.handleAdminInput(chatID, lang, u, body)
		} else {
			u.clearSession()
			rt.showMenu(chatID, lang, userID, "")
		}
		return
	case "awaiting_new_receipt":
		receipt := text
		if receipt == "" {
			receipt = strings.TrimSpace(msg.Caption)
		}
		fileID, fileKind, rejectedDoc := receiptFileFromMessage(msg)
		if rejectedDoc {
			// Round 59: a non-image document is not a receipt;
			// keep waiting for a photo/text instead of storing it.
			rt.presentHTML(chatID, sbTr(lang, "receipt_image_only"),
				inlineKeyboard([]map[string]any{kbButton(sbTr(lang, "cancel"), "cancel")}))
			return
		}
		if receipt == "" && fileID == "" {
			rt.presentHTML(chatID, sbTr(lang, "resend_prompt"),
				inlineKeyboard([]map[string]any{kbButton(sbTr(lang, "cancel"), "cancel")}))
			return
		}
		rt.finishResendReceipt(chatID, lang, u,
			sbTruncateRunes(receipt, 500), fileID, fileKind)
		return
	case "awaiting_receipt":
		if _, ok := rt.planByID(u.Session.PlanID); !ok {
			u.clearSession()
			rt.presentHTML(chatID, sbTr(lang, "order_expired"), inlineKeyboard(sbMainRow(lang)))
			rt.showProfiles(chatID, lang, "buy")
			return
		}
		receipt := text
		if receipt == "" {
			receipt = strings.TrimSpace(msg.Caption)
		}
		fileID, fileKind, rejectedDoc := receiptFileFromMessage(msg)
		if rejectedDoc {
			// Round 59: non-image document refused as a receipt;
			// the session keeps waiting for a photo/text.
			rt.presentHTML(chatID, sbTr(lang, "receipt_image_only"),
				inlineKeyboard([]map[string]any{kbButton(sbTr(lang, "cancel"), "cancel")}))
			return
		}
		u.Session.ReceiptText = sbTruncateRunes(receipt, 500)
		u.Session.ReceiptFileID = fileID
		u.Session.ReceiptKind = fileKind
		if u.Session.ReceiptText == "" && u.Session.ReceiptFileID == "" {
			// Nothing receipt-like arrived; keep waiting, re-prompt.
			rt.presentHTML(chatID, sbTr(lang, "receipt_prompt"),
				inlineKeyboard([]map[string]any{kbButton(sbTr(lang, "cancel"), "cancel")}))
			return
		}
		rt.createOrder(chatID, lang, u)
		return
	case "awaiting_support":
		u.clearSession()
		fileID, fileKind := "", ""
		if len(msg.Photo) > 0 {
			fileID, fileKind = msg.Photo[len(msg.Photo)-1].FileID, "photo"
		} else if msg.Document != nil && msg.Document.FileID != "" {
			fileID, fileKind = msg.Document.FileID, "document"
		}
		if text == "" {
			text = strings.TrimSpace(msg.Caption)
		}
		if text == "" && fileID == "" {
			rt.showMenu(chatID, lang, userID, "")
			return
		}
		recent := 0
		for _, r := range rt.state.Requests {
			if r.TelegramUserID == userID && r.CreatedAt > rt.now-3600 {
				recent++
			}
		}
		if recent >= 5 {
			_ = rt.send(chatID, sbTr(lang, "duplicate_order"), nil)
			return
		}
		if text == "" {
			text = sbTr(lang, "support_media")
		}
		req := rt.createRequest("support", msg.From, sbTruncateRunes(text, 2000))
		req.FileID, req.FileKind = fileID, fileKind
		rt.saveState()
		rt.notifyAdminRequest(req)
		rt.presentHTML(chatID, fmt.Sprintf(sbTr(lang, "support_sent"), req.ID),
			inlineKeyboard(sbMainRow(lang)))
		return
	case "awaiting_link":
		u.clearSession()
		rt.finishLink(chatID, lang, msg, text)
		return
	}

	rt.showMenu(chatID, lang, userID, "")
}

func (rt *salesBotRuntime) adminOnly(chatID int64, lang string, userID int64) bool {
	if rt.isAdmin(userID) {
		return true
	}
	_ = rt.send(chatID, sbTr(lang, "admin_only"), nil)
	return false
}

func (rt *salesBotRuntime) orderSummary(lang string, plan service.SalesPlan, sess salesBotSession) string {
	lines := []string{
		sbTr(lang, "summary"), "",
		fmt.Sprintf("%s %s: <b>%s</b>", sbProfileIcon(plan.ProfilePlan),
			sbTr(lang, "profile"), sbEsc(sbProfileLabel(plan.ProfilePlan, lang))),
		fmt.Sprintf("⏳ %s: %s", sbTr(lang, "term"), sbDurationText(plan.Months, plan.Days, lang)),
		fmt.Sprintf("📊 %s: %s", sbTr(lang, "volume"), sbQuotaText(plan.TrafficGB, lang)),
		fmt.Sprintf("💰 %s: <b>%s</b>", sbTr(lang, "price"), sbFormatPrice(plan.Price, lang)),
	}
	if discount := rt.sessionDiscount(sess, plan.Price); discount > 0 {
		lines = append(lines,
			fmt.Sprintf("🎟 %s <code>%s</code>: −%s",
				shopText(lang, "کد تخفیف", "Discount code"), sbEsc(sess.CouponCode),
				sbFormatPrice(discount, lang)),
			fmt.Sprintf("💰 %s: <b>%s</b>",
				shopText(lang, "مبلغ قابل پرداخت", "Amount due"),
				sbFormatPrice(plan.Price-discount, lang)))
	}
	if sess.ReceiptText != "" {
		lines = append(lines, fmt.Sprintf("🧾 %s: %s", sbTr(lang, "receipt"),
			sbEsc(sbTruncateRunes(sess.ReceiptText, 300))))
	} else if sess.ReceiptFileID != "" {
		key := "receipt_photo"
		if sess.ReceiptKind == "document" {
			key = "receipt_file"
		}
		lines = append(lines, fmt.Sprintf("🧾 %s: %s", sbTr(lang, "receipt"), sbTr(lang, key)))
	}
	return strings.Join(lines, "\n")
}

func sbRandomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (rt *salesBotRuntime) snapshotSession(u *salesBotUser, plan service.SalesPlan) {
	u.Session.UserID = u.ID
	u.Session.SnapPrice = plan.Price
	u.Session.SnapDays = plan.Days
	u.Session.SnapMonths = plan.Months
	u.Session.SnapQuotaGB = plan.TrafficGB
	u.Session.SnapProfile = plan.ProfilePlan
	if u.Session.Nonce == "" {
		u.Session.Nonce = sbRandomHex(16)
	}
}

// askConfirm shows the order summary with confirm-&-pay / edit /
// cancel. Editing returns to profile selection, keeping a renewal's
// target subscription.
func (rt *salesBotRuntime) askConfirm(chatID int64, lang string, u *salesBotUser, plan service.SalesPlan) {
	rt.snapshotSession(u, plan)
	u.SessionState = "awaiting_confirm"
	rt.touchSession(u)
	rows := [][]map[string]any{
		{kbButton(sbTr(lang, "confirm_order"), "pay:"+u.Session.Nonce)},
	}
	if u.Session.CouponCode == "" {
		rows = append(rows, []map[string]any{
			kbButton(shopText(lang, "🎟 کد تخفیف دارم", "🎟 I have a discount code"), "coupon:enter"),
		})
	} else {
		rows = append(rows, []map[string]any{
			kbButton(shopText(lang, "🎟 حذف کد تخفیف", "🎟 Remove discount code"), "coupon:clear"),
		})
	}
	rows = append(rows, []map[string]any{
		kbButton(sbTr(lang, "edit"), "editorder"),
		kbButton(sbTr(lang, "cancel"), "cancel"),
	})
	rt.presentHTML(chatID, rt.orderSummary(lang, plan, u.Session), inlineKeyboard(rows...))
}

// showPayment is the card-to-card screen and nothing else: amount,
// copyable card number (+ native copy button), card holder, and the
// send-receipt / cancel buttons. The receipt itself can be sent
// straight away or after tapping "Send receipt".
func (rt *salesBotRuntime) showPayment(chatID int64, lang string, u *salesBotUser, plan service.SalesPlan) {
	rt.markEffect("buy_dns")
	if !sbValidPlan(plan) || !sbValidCard(rt.cfg.CardNumber) {
		u.SessionState = "awaiting_confirm"
		rt.touchSession(u)
		rt.presentHTML(chatID, sbTr(lang, "card_missing"), inlineKeyboard(
			[]map[string]any{kbButton(sbTr(lang, "menu_support"), "menu:support")},
			[]map[string]any{kbButton(sbTr(lang, "cancel"), "cancel")},
		))
		return
	}
	u.SessionState = "awaiting_receipt"
	due := plan.Price - rt.sessionDiscount(u.Session, plan.Price)
	// Split wallet+card: quote the wallet share now, debit it only
	// when the receipt creates the order (createOrder re-checks the
	// balance still yields this exact share). The card amount the
	// buyer must transfer is the external share only.
	split := u.Session.PayMethod == "wallet_card" && rt.walletEnabled() &&
		u.WalletBalance > 0 && u.WalletBalance < due
	if u.Session.PayMethod == "wallet_card" && !split {
		u.Session.PayMethod = "card"
	}
	u.Session.WalletShare = 0
	lines := []string{sbTr(lang, "pay_title"), ""}
	if split {
		u.Session.WalletShare = splitWalletShare(u.WalletBalance, due)
		lines = append(lines, splitShareLines(lang, due, u.Session.WalletShare)...)
		lines = append(lines, shopText(lang,
			"فقط باقی‌مانده را کارت‌به‌کارت کنید؛ سهم کیف پول هنگام ثبت سفارش از موجودی کم می‌شود.",
			"Transfer only the remaining amount; the wallet share is deducted when the order is registered."))
	} else {
		lines = append(lines,
			fmt.Sprintf("💰 %s: <b>%s</b>", sbTr(lang, "amount_due"), sbFormatPrice(due, lang)))
	}
	rt.touchSession(u)
	if due != plan.Price {
		lines = append(lines, fmt.Sprintf("🎟 %s: −%s",
			shopText(lang, "تخفیف", "Discount"), sbFormatPrice(plan.Price-due, lang)))
	}
	rows := [][]map[string]any{}
	card := strings.TrimSpace(rt.cfg.CardNumber)
	if rt.shop().CardShowAfterFirst && card != "" {
		paidBefore := false
		for _, o := range rt.state.Orders {
			if o.TelegramUserID == u.ID && o.Status == "approved" {
				paidBefore = true
			}
		}
		if !paidBefore {
			lines = append(lines, "", shopText(lang,
				"شماره کارت بعد از اولین پرداخت موفق نشان داده می‌شود؛ برای پرداخت اول به پشتیبانی پیام بدهید.",
				"The card number is shown after your first successful payment; message support for the first payment."))
			card = ""
		}
	}
	if card != "" {
		lines = append(lines, "",
			sbTr(lang, "card_number")+":",
			"<code>"+sbEsc(card)+"</code>")
		if holder := strings.TrimSpace(rt.cfg.CardHolder); holder != "" {
			lines = append(lines, fmt.Sprintf("%s: %s", sbTr(lang, "card_holder"), sbEsc(holder)))
		}
		if len([]rune(card)) <= 256 {
			rows = append(rows, []map[string]any{kbCopyButton(sbTr(lang, "copy_card"), card)})
		}
		rows = append(rows, []map[string]any{kbButton(sbTr(lang, "send_receipt"), "receipt:send")})
	} else {
		lines = append(lines, "", sbTr(lang, "card_missing"))
		rows = append(rows, []map[string]any{kbButton(sbTr(lang, "menu_support"), "menu:support")})
	}
	rows = append(rows, []map[string]any{kbButton(sbTr(lang, "cancel"), "cancel")})
	rt.presentHTML(chatID, strings.Join(lines, "\n"), inlineKeyboard(rows...))
}

func (rt *salesBotRuntime) showReceiptPrompt(chatID int64, lang string) {
	rt.markEffect("receipt")
	rt.presentHTML(chatID, sbTr(lang, "receipt_prompt"),
		inlineKeyboard([]map[string]any{kbButton(sbTr(lang, "cancel"), "cancel")}))
}

func (rt *salesBotRuntime) showSupport(chatID int64, lang string, u *salesBotUser) {
	rt.markEffect("support")
	if !rt.featureOn("support") && !rt.isAdmin(u.ID) {
		rt.presentHTML(chatID, sbEsc(rt.supportText(lang)), inlineKeyboard(sbMainRow(lang)))
		return
	}
	u.SessionState = "awaiting_support"
	u.Session = salesBotSession{}
	rt.touchSession(u)
	text := sbTr(lang, "support_title") + "\n" + sbEsc(rt.supportText(lang)) +
		"\n\n" + sbTr(lang, "support_ask")
	rt.presentHTML(chatID, text, inlineKeyboard(
		[]map[string]any{
			kbButton(shopText(lang, "🎫 تیکت جدید", "🎫 New ticket"), "ticket:new"),
			kbButton(sbTr(lang, "menu_tickets"), "menu:tickets"),
		},
		sbBackCancelRow(lang, "menu:main")))
}

// trialTerms is the one place trial profile/days/quota are resolved, so
// the offer card, the stale-button check and the delivered account can
// never disagree (a 30-day config used to display 30 and deliver 7).
func (rt *salesBotRuntime) trialTerms() (string, int, float64) {
	profile := matcher.NormalizePlan(rt.cfg.TrialProfile)
	allowed, _ := rt.ws.allowedPlans()
	// Round 14: a reseller bot's trial profile is bounded by the
	// reseller's allowed plans, exactly like a paid provision.
	// Round 78: an explicit [] allowed set (or a vanished
	// reseller) means NO trial profile — profile "" and the
	// callers refuse — never a gaming fallback.
	if rt.ws.salesScope != "" && rt.ws.db != nil {
		if reseller, err := rt.ws.db.GetReseller(rt.ws.salesScope); err == nil && reseller != nil {
			allowed = rt.ws.resellerAllowedPlans(reseller)
		} else {
			allowed = []string{}
		}
	}
	if len(allowed) == 0 {
		profile = ""
	} else {
		ok := false
		for _, a := range allowed {
			if a == profile {
				ok = true
			}
		}
		if !ok {
			profile = allowed[0]
		}
	}
	if profile == "" && len(allowed) > 0 {
		profile = matcher.PlanGaming
	}
	days := rt.cfg.TrialDays
	if days < 1 {
		days = 1
	}
	if days > 7 {
		days = 7
	}
	quota := rt.cfg.TrialQuotaGB
	if quota <= 0 {
		quota = 1
	}
	if quota > 1000 {
		quota = 1000
	}
	return profile, days, quota
}

func (rt *salesBotRuntime) showTrial(chatID int64, lang string, u *salesBotUser) {
	rt.markEffect("trial")
	if rt.salesPaused(false) && !rt.isAdmin(u.ID) {
		rt.showPaused(chatID, lang)
		return
	}
	if !rt.joinGateOK(chatID, lang, u.ID, "menu:trial") {
		return
	}
	if !rt.cfg.TrialEnabled || !rt.featureOn("trial") {
		rt.presentHTML(chatID, sbTr(lang, "trial_disabled"), inlineKeyboard(sbMainRow(lang)))
		return
	}
	// Round 14: a disabled/suspended reseller offers no trial
	// (finishTrial re-checks caps under the lock regardless).
	if rt.ws.salesScope != "" && rt.ws.db != nil {
		reseller, err := rt.ws.db.GetReseller(rt.ws.salesScope)
		if err != nil || reseller == nil || !reseller.Enabled {
			rt.presentHTML(chatID, sbTr(lang, "trial_disabled"), inlineKeyboard(sbMainRow(lang)))
			return
		}
		if _, active := rt.ws.resellerWalletState(reseller, rt.now, true); !active {
			rt.presentHTML(chatID, sbTr(lang, "trial_disabled"), inlineKeyboard(sbMainRow(lang)))
			return
		}
	}
	profile, days, quota := rt.trialTerms()
	if profile == "" {
		// Round 78: no allowed plan in this scope, no trial.
		rt.presentHTML(chatID, sbTr(lang, "trial_disabled"), inlineKeyboard(sbMainRow(lang)))
		return
	}
	u.SessionState = "trial_offer"
	u.Session = salesBotSession{TrialNonce: sbRandomHex(12)}
	rt.touchSession(u)
	u.Session.TrialProfile, u.Session.TrialDays, u.Session.TrialQuotaGB = profile, days, quota
	text := rt.introLine("trial_intro") + sbTr(lang, "trial_title") + "\n" + fmt.Sprintf(sbTr(lang, "trial_info"),
		sbProfileIcon(profile)+" "+sbEsc(sbProfileLabel(profile, lang)), days, sbQuotaText(quota, lang))
	rt.presentHTML(chatID, text, inlineKeyboard(
		[]map[string]any{kbButton(sbTr(lang, "trial_start"), "trial:start:"+u.Session.TrialNonce)},
		sbBackCancelRow(lang, "menu:main"),
	))
}

func (rt *salesBotRuntime) showLink(chatID int64, lang string, u *salesBotUser) {
	u.SessionState = "awaiting_link"
	u.Session = salesBotSession{}
	rt.touchSession(u)
	rt.presentHTML(chatID, sbTr(lang, "link_title")+"\n"+sbTr(lang, "link_ask"),
		inlineKeyboard(sbBackCancelRow(lang, "menu:main")))
}

// --- lists -------------------------------------------------------------------------

func (rt *salesBotRuntime) ownOrders(userID int64) []*salesBotOrder {
	var out []*salesBotOrder
	for _, o := range rt.state.Orders {
		if o.TelegramUserID == userID {
			out = append(out, o)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt > out[j].CreatedAt })
	return out
}

func sbOrderStatusIcon(status string) string {
	switch status {
	case "approved":
		return "✅"
	case "rejected":
		return "❌"
	case "provisioning":
		return "🔄"
	case "awaiting_payment":
		return "🌐"
	}
	return "⏳"
}

func (rt *salesBotRuntime) showFAQ(chatID int64, lang string) {
	rt.markEffect("faq")
	body := sbTr(lang, "faq_title") + "\n\n" + rt.sbTrNoPassword(lang, "faq_body")
	// Round 19: the operator's own FAQ text (portal bot_faq ->
	// scoped shop Texts["faq"]) rides under the built-in body;
	// it used to be stored and never shown.
	if faq := strings.TrimSpace(rt.shop().Texts["faq"]); faq != "" {
		body += "\n\n" + sbEsc(faq)
	}
	if rt.ws.ownNodeMissing() {
		body = ownNodeWarningText(lang) + "\n\n" + body
	}
	rt.presentHTML(chatID, body,
		inlineKeyboard(
			[]map[string]any{kbButton(sbTr(lang, "menu_support"), "menu:support")},
			sbMainRow(lang),
		))
}

func (rt *salesBotRuntime) startResendReceipt(chatID int64, lang string, u *salesBotUser, orderID string) {
	order, ok := rt.state.Orders[orderID]
	if !ok || order.TelegramUserID != u.ID || order.Status != "rejected" {
		rt.presentHTML(chatID, sbTr(lang, "resend_unavailable"), inlineKeyboard(
			[]map[string]any{kbButton(sbTr(lang, "menu_orders"), "menu:orders")},
			sbMainRow(lang)))
		return
	}
	if order.ReceiptResubmits >= sbMaxReceiptResubmits {
		rt.presentHTML(chatID, sbTr(lang, "resend_limit"), inlineKeyboard(
			[]map[string]any{kbButton(sbTr(lang, "menu_support"), "menu:support")},
			sbMainRow(lang)))
		return
	}
	if order.ExternalRefunded {
		// The paid external share already went back to the wallet;
		// a fresh receipt on this order would double-count it.
		rt.presentHTML(chatID, shopText(lang,
			"مبلغ این سفارش به کیف پول شما برگشته است؛ برای خرید دوباره از منوی خرید سفارش تازه ثبت کنید.",
			"This order was refunded to your wallet; place a fresh order from the buy menu."),
			inlineKeyboard(
				[]map[string]any{kbButton(sbTr(lang, "menu_buy"), "menu:buy")},
				sbMainRow(lang)))
		return
	}
	u.SessionState = "awaiting_new_receipt"
	u.Session = salesBotSession{ResendOrderID: orderID}
	rt.touchSession(u)
	text := fmt.Sprintf("%s: <code>%s</code>\n\n%s",
		sbTr(lang, "order_code"), sbOrderCode(orderID),
		sbTr(lang, "resend_prompt"))
	if order.WalletUsed > 0 && order.WalletRefunded {
		text += "\n\n" + strings.Join(splitShareLines(lang, order.Price, order.WalletUsed), "\n") +
			"\n" + shopText(lang,
			"رسید باید فقط برای باقی‌مانده باشد؛ سهم کیف پول که برگشته بود هنگام ثبت رسید دوباره کم می‌شود.",
			"The receipt must cover only the remaining amount; the refunded wallet share is deducted again when the receipt is registered.")
	}
	rt.presentHTML(chatID, text,
		inlineKeyboard([]map[string]any{kbButton(sbTr(lang, "cancel"), "cancel")}))
}

func (rt *salesBotRuntime) finishResendReceipt(chatID int64, lang string, u *salesBotUser, receipt, fileID, fileKind string) {
	order, ok := rt.state.Orders[u.Session.ResendOrderID]
	if !ok || order.TelegramUserID != u.ID || order.Status != "rejected" ||
		order.ReceiptResubmits >= sbMaxReceiptResubmits {
		u.clearSession()
		rt.presentHTML(chatID, sbTr(lang, "resend_unavailable"), inlineKeyboard(
			[]map[string]any{kbButton(sbTr(lang, "menu_orders"), "menu:orders")},
			sbMainRow(lang)))
		return
	}
	if order.ExternalRefunded {
		u.clearSession()
		rt.presentHTML(chatID, sbTr(lang, "resend_unavailable"), inlineKeyboard(
			[]map[string]any{kbButton(sbTr(lang, "menu_orders"), "menu:orders")},
			sbMainRow(lang)))
		return
	}
	// Round 86: resubmitting re-enters pending like a fresh
	// checkout, so the sales pause for this order kind applies
	// here too (mini-app parity; exemptions in
	// resendReceiptPaused). The order stays rejected and
	// resendable once sales resume.
	if rt.resendReceiptPaused(order) {
		u.clearSession()
		rt.showPaused(chatID, lang)
		return
	}
	// Resubmitting re-enters pending: the pending limit, the
	// first-buy slot and the coupon use are all re-acquired here
	// (rejection released them), never silently double-held.
	rt.expireAwaitingPayments()
	if limit := rt.pendingLimit(); limit > 0 && rt.pendingOrderCount(u.ID) >= limit {
		u.clearSession()
		rt.presentHTML(chatID, sbTr(lang, "duplicate_order"), inlineKeyboard(sbMainRow(lang)))
		return
	}
	if order.FirstBuyReserved && rt.firstBuyPercentFor(u.ID, order.ID) == 0 &&
		rt.shop().FirstBuyPercent > 0 {
		// Another order took (or consumed) the first-buy slot
		// while this one was rejected; its price no longer holds.
		u.clearSession()
		rt.presentHTML(chatID, shopText(lang,
			"تخفیف خرید اول این سفارش دیگر در دسترس نیست؛ برای خرید با قیمت روز از منوی خرید سفارش تازه ثبت کنید.",
			"This order's first-buy discount is no longer available; place a fresh order from the buy menu at the current price."),
			inlineKeyboard([]map[string]any{kbButton(sbTr(lang, "menu_buy"), "menu:buy")}, sbMainRow(lang)))
		return
	}
	if order.DiscountCode != "" && !order.CouponCounted {
		if _, reason := rt.couponDiscountFor(order.DiscountCode, order.ListPrice, u.ID); reason != "" {
			u.clearSession()
			rt.presentHTML(chatID, couponReasonText(lang, reason), inlineKeyboard(sbMainRow(lang)))
			return
		}
	}
	// Round 82: rejection freed this order's stock slot and
	// another order may have taken the last one meanwhile;
	// re-entering pending must re-acquire stock like checkout
	// does, never bypass the cap. Renewals are exempt and the
	// order itself is not counted. Refused before any money or
	// coupon moves, so the order stays rejected and resendable
	// if a slot frees up.
	if rt.orderStockExhausted(order) {
		u.clearSession()
		rt.presentHTML(chatID, sbTr(lang, "plan_unavailable"), inlineKeyboard(sbMainRow(lang)))
		return
	}
	// Round 82: snapshot for save-failure rollback below (mini-app
	// parity). Without it a failed save left the order pending in
	// memory with the wallet share already debited and the coupon
	// counted, and the next unrelated save persisted that orphan.
	snapshot := *order
	couponWasCounted := order.CouponCounted
	walletWasRefunded := order.WalletRefunded
	sessionState, session := u.SessionState, u.Session
	sum := sha256.Sum256([]byte(fileKind + "|" + fileID + "|" + strings.TrimSpace(receipt)))
	hash := hex.EncodeToString(sum[:])
	for _, o := range rt.state.Orders {
		if o.ID != order.ID && o.ReceiptHash == hash && o.Status != "rejected" {
			rt.presentHTML(chatID, sbTr(lang, "receipt_reused"),
				inlineKeyboard([]map[string]any{kbButton(sbTr(lang, "cancel"), "cancel")}))
			return
		}
	}
	if order.WalletUsed > 0 && order.WalletRefunded {
		// Rejection returned the wallet share; registering a fresh
		// receipt debits it again, so the order is never approved
		// for the external share alone. Insufficient balance keeps
		// the order rejected and debits nothing.
		if _, ok := rt.walletMove(u.ID, -order.WalletUsed, "purchase", order.ID); !ok {
			u.clearSession()
			rt.presentHTML(chatID, checkoutErrText(lang, "wallet_low"),
				inlineKeyboard(sbMainRow(lang)))
			return
		}
		order.WalletRefunded = false
	}
	order.ReceiptText, order.ReceiptFileID, order.ReceiptKind = receipt, fileID, fileKind
	order.ReceiptHash = hash
	rt.countCouponUse(order)
	order.Status = "pending"
	order.RejectReason = ""
	order.DecidedBy, order.DecidedAt = "", 0
	order.ReceiptResubmits++
	order.UpdatedAt = rt.now
	u.clearSession()
	if err := rt.saveState(); err != nil {
		// Round 82: roll back in memory (status, coupon, wallet
		// share, session) exactly like the mini-app resend, so a
		// later save cannot persist a pending order the admin was
		// never notified of with the buyer's money already taken.
		if order.CouponCounted && !couponWasCounted {
			rt.releaseCouponUse(order)
		}
		walletMoved := order.WalletUsed > 0 &&
			walletWasRefunded && !order.WalletRefunded
		*order = snapshot
		if walletMoved {
			rt.walletMove(u.ID, order.WalletUsed,
				"refund", order.ID+":resend-rollback")
		}
		u.SessionState, u.Session = sessionState, session
		rt.noteError("resent receipt save failed: %v", err)
		rt.presentHTML(chatID, checkoutErrText(lang, "receipt_save_failed"),
			inlineKeyboard(sbMainRow(lang)))
		return
	}
	text := fmt.Sprintf("%s\n\n%s: <code>%s</code>",
		sbTr(lang, "receipt_resent"), sbTr(lang, "order_code"),
		sbOrderCode(order.ID))
	if !rt.notifyAdminOrder(order) {
		text += "\n\n" + receiptNotifyWarning(lang)
	}
	rt.markEffect("receipt")
	rt.presentHTML(chatID, text, inlineKeyboard(
		[]map[string]any{kbButton(sbTr(lang, "menu_orders"), "menu:orders")},
		sbMainRow(lang)))
}

func (rt *salesBotRuntime) showOrders(chatID int64, lang string, userID int64) {
	rt.sendBanner(chatID, "orders")
	orders := rt.ownOrders(userID)
	if len(orders) == 0 {
		rt.presentHTML(chatID, sbTr(lang, "no_orders"), inlineKeyboard(
			[]map[string]any{kbButton(sbTr(lang, "menu_buy"), "menu:buy")},
			sbMainRow(lang),
		))
		return
	}
	if len(orders) > 5 {
		orders = orders[:5]
	}
	lines := []string{rt.introLine("orders_intro") + sbTr(lang, "your_orders"), ""}
	rows := [][]map[string]any{}
	for _, o := range orders {
		if o.Kind == "topup" {
			lines = append(lines,
				fmt.Sprintf("%s 👛 <b>%s</b>", sbOrderStatusIcon(o.Status),
					shopText(lang, "شارژ کیف پول", "Wallet top-up")),
				fmt.Sprintf("💰 %s · %s", sbFormatPrice(o.Price, lang),
					sbTr(lang, "status_"+o.Status)),
				fmt.Sprintf("%s: <code>%s</code>", sbTr(lang, "order_code"),
					sbOrderCode(o.ID)), "")
			continue
		}
		lines = append(lines,
			fmt.Sprintf("%s %s <b>%s</b> · %s · %s", sbOrderStatusIcon(o.Status),
				sbProfileIcon(o.Profile), sbEsc(sbProfileLabel(o.Profile, lang)),
				sbDurationText(o.Months, o.Days, lang), sbQuotaText(o.QuotaGB, lang)),
			fmt.Sprintf("💰 %s · %s", sbFormatPrice(o.Price, lang),
				sbTr(lang, "status_"+o.Status)),
			fmt.Sprintf("%s: <code>%s</code>", sbTr(lang, "order_code"),
				sbOrderCode(o.ID)))
		if o.WalletUsed > 0 && o.WalletUsed < o.Price {
			lines = append(lines, splitShareLines(lang, o.Price, o.WalletUsed)[1:]...)
		}
		if o.Status == "rejected" {
			if label := sbRejectReasonLabel(o.RejectReason, lang); label != "" {
				lines = append(lines, fmt.Sprintf("%s: %s",
					sbTr(lang, "reject_reason"), sbEsc(label)))
			}
			// No resend once the paid external share was refunded
			// to the wallet: a fresh receipt would double-count it.
			if !o.ExternalRefunded {
				rows = append(rows, []map[string]any{kbButton(
					sbTr(lang, "resend_receipt")+" ("+sbOrderCode(o.ID)+")",
					"order:resend:"+o.ID)})
			}
		}
		lines = append(lines, "")
	}
	rows = append(rows,
		[]map[string]any{kbButton(sbTr(lang, "menu_subs"), "menu:subs")},
		sbMainRow(lang))
	rt.presentHTML(chatID, strings.Join(lines, "\n"), inlineKeyboard(rows...))
}

func (rt *salesBotRuntime) ownSubscriptions(userID int64) []*salesBotSubscription {
	var out []*salesBotSubscription
	for _, s := range rt.state.Subscriptions {
		if s.TelegramUserID == userID {
			out = append(out, s)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt > out[j].CreatedAt })
	return out
}

func (rt *salesBotRuntime) clientFor(sub *salesBotSubscription) *database.Client {
	if rt.ws.clients == nil || sub == nil {
		return nil
	}
	client, err := rt.ws.clients.GetClient(sub.PanelClientID)
	if err != nil {
		return nil
	}
	if !client.ExpiresAt.IsZero() {
		sub.ExpiresAt = client.ExpiresAt.Unix()
		sub.UpdatedAt = rt.now
	}
	return client
}

// subscriptionCard is the status/expiry/days-left/usage card used in
// "My subscriptions" (HTML; the link rides in a copyable code block).
func (rt *salesBotRuntime) subscriptionCard(lang string, sub *salesBotSubscription, client *database.Client) string {
	profile := ""
	if sub != nil {
		profile = sub.Profile
	}
	if client != nil && client.ProfilePlan != "" {
		profile = client.ProfilePlan
	}
	profile = sbGamingProfile(profile)
	var expiry int64
	if sub != nil {
		expiry = sub.ExpiresAt
	}
	if client != nil && !client.ExpiresAt.IsZero() {
		expiry = client.ExpiresAt.Unix()
	}
	statusKey, statusIcon := "active", "🟢"
	switch {
	case expiry > 0 && expiry <= rt.now:
		statusKey, statusIcon = "expired_status", "🔴"
	case client != nil && !client.Enabled:
		statusKey, statusIcon = "disabled", "🔴"
	case client != nil && client.TrafficLimitGB > 0 &&
		float64(client.TrafficUsedBytes) >= client.TrafficLimitGB*1024*1024*1024:
		statusKey, statusIcon = "quota_done", "🟠"
	}
	lines := []string{
		fmt.Sprintf("%s <b>%s</b> · %s %s", sbProfileIcon(profile),
			sbEsc(sbProfileLabel(profile, lang)), statusIcon, sbTr(lang, statusKey)),
	}
	if expiry > 0 {
		line := fmt.Sprintf("📅 %s: %s", sbTr(lang, "expiry"), sbFmtDate(expiry))
		if left := sbDaysLeft(rt.now, expiry); left > 0 {
			line += " · " + fmt.Sprintf(sbTr(lang, "days_left"), left)
		}
		lines = append(lines, line)
	}
	if client != nil {
		lines = append(lines, fmt.Sprintf("📊 %s: %.2f GB / %s", sbTr(lang, "used"),
			float64(client.TrafficUsedBytes)/float64(1024*1024*1024),
			sbQuotaText(client.TrafficLimitGB, lang)))
		if link := rt.ws.subscriptionLinkForClient(client); link != "" {
			lines = append(lines, "🔗 "+sbTr(lang, "link")+":", "<code>"+sbEsc(link)+"</code>")
		}
		if secret := rt.deliveryRegisterSecret(client); secret != "" {
			lines = append(lines, sbTr(lang, "register_secret")+":", "<code>"+sbEsc(secret)+"</code>")
		}
	}
	return strings.Join(lines, "\n")
}

func (rt *salesBotRuntime) showSubscriptions(chatID int64, lang string, userID int64) {
	rt.markEffect("my_subs")
	rt.sendBanner(chatID, "mysubs")
	subs := rt.ownSubscriptions(userID)
	footer := [][]map[string]any{
		{kbButton(sbTr(lang, "menu_link"), "menu:link"),
			kbButton(sbTr(lang, "menu_orders"), "menu:orders")},
		{kbButton(sbTr(lang, "menu_support"), "menu:support"),
			kbButton(sbTr(lang, "main_menu"), "menu:main")},
	}
	if len(subs) == 0 {
		rows := [][]map[string]any{{kbButton(sbTr(lang, "menu_buy"), "menu:buy")}}
		if rt.cfg.TrialEnabled {
			rows = append(rows, []map[string]any{kbButton(sbTr(lang, "menu_trial"), "menu:trial")})
		}
		rt.presentHTML(chatID, sbTr(lang, "no_subs"), inlineKeyboard(append(rows, footer...)...))
		return
	}
	parts := []string{rt.introLine("mysubs_intro") + sbTr(lang, "your_subs"), ""}
	rows := [][]map[string]any{}
	for _, sub := range subs {
		client := rt.clientFor(sub)
		if client == nil {
			continue
		}
		parts = append(parts, rt.subscriptionCard(lang, sub, client), "")
		rows = append(rows, []map[string]any{kbButton(
			sbTr(lang, "menu_renew")+" · "+sbProfileLabel(sub.Profile, lang),
			"renewsub:"+sub.PanelClientID)})
		if !client.ExpiresAt.IsZero() {
			label := shopText(lang, "🔁 تمدید خودکار: خاموش", "🔁 Auto-renew: off")
			if sub.AutoRenew {
				label = shopText(lang,
					fmt.Sprintf("🔁 تمدید خودکار: روشن (سقف %s)", sbFormatPrice(sub.AutoRenewMaxAmount, lang)),
					fmt.Sprintf("🔁 Auto-renew: on (cap %s)", sbFormatPrice(sub.AutoRenewMaxAmount, lang)))
			}
			rows = append(rows, []map[string]any{kbButton(label, "autorenew:"+sub.PanelClientID)})
		}
	}
	if len(rows) == 0 {
		rt.presentHTML(chatID, sbTr(lang, "no_subs"), inlineKeyboard(append([][]map[string]any{{kbButton(sbTr(lang, "menu_buy"), "menu:buy")}}, footer...)...))
		return
	}
	rt.presentHTML(chatID, strings.Join(parts, "\n"), inlineKeyboard(append(rows, footer...)...))
}

// --- callbacks ------------------------------------------------------------------------

func (rt *salesBotRuntime) handleCallback(cb *tgCallback) {
	if cb.From == nil {
		return
	}
	userID := cb.From.ID
	chatID := userID
	if cb.Message != nil && cb.Message.Chat.Type != "" && cb.Message.Chat.Type != "private" {
		lang := "en"
		if existing := rt.state.Users[strconv.FormatInt(userID, 10)]; existing != nil && existing.Lang != "" {
			lang = existing.Lang
		}
		rt.answerCallback(cb.ID, sbTr(lang, "private_only"))
		return
	}
	u := rt.user(cb.From)
	lang := u.Lang
	if cb.Message != nil {
		if cb.Message.Chat.ID != 0 {
			chatID = cb.Message.Chat.ID
		}
		rt.editChatID, rt.editMsgID = chatID, cb.Message.MessageID
	}
	data := strings.TrimSpace(cb.Data)
	if rt.isBlocked(userID) && !rt.isAdmin(userID) {
		rt.answerCallback(cb.ID, sbTr(lang, "blocked"))
		return
	}
	if section := reactionSectionForCallback(data); section != "" && cb.Message != nil {
		rt.react(chatID, cb.Message.MessageID, userID, section)
	}
	if rt.sessionExpired(u) {
		u.clearSession()
	}

	if strings.HasPrefix(data, "lang:") {
		if v := strings.TrimPrefix(data, "lang:"); v == "fa" || v == "en" {
			u.Lang = v
			lang = v
		}
		u.clearSession()
		rt.answerCallback(cb.ID, "")
		if rt.rulesAccepted(u) {
			rt.showMenu(chatID, lang, userID, "")
		} else {
			rt.showRules(chatID, lang)
		}
		return
	}
	if data == "rules:accept" {
		u.RulesAcceptedAt = rt.now
		u.RulesVersion = rt.rulesVersion()
		rt.saveState()
		rt.answerCallback(cb.ID, "")
		rt.showMenu(chatID, lang, userID, sbTr(lang, "accepted"))
		return
	}
	// The admin's order decision is not a menu: it must work even if the
	// admin has not personally accepted the shop rules yet, or the first
	// order's approve button would bounce into the rules screen.
	if rt.isAdmin(userID) && (strings.HasPrefix(data, "order:approve:") ||
		strings.HasPrefix(data, "order:reject:") || strings.HasPrefix(data, "ord:rj:") ||
		strings.HasPrefix(data, "order:receipt:")) {
		rt.decideOrder(chatID, cb, data)
		return
	}
	// Admin dashboard buttons likewise work before the admin personally
	// accepts the shop rules; management is not a buyer flow.
	if rt.isAdmin(userID) && (data == "menu:admin" || strings.HasPrefix(data, "adm:")) {
		rt.answerCallback(cb.ID, "")
		if data == "menu:admin" {
			rt.showAdmin(chatID, lang, userID)
		} else {
			rt.adminAction(chatID, lang, userID, data)
		}
		return
	}
	if !rt.rulesAccepted(u) {
		rt.answerCallback(cb.ID, sbTr(lang, "must_accept"))
		rt.showRules(chatID, lang)
		return
	}
	if rt.shopCallback(chatID, lang, u, cb, data) {
		return
	}

	switch {
	case data == "menu:main":
		u.clearSession()
		rt.answerCallback(cb.ID, "")
		rt.showMenu(chatID, lang, userID, "")
	case data == "menu:rules":
		rt.answerCallback(cb.ID, "")
		rt.sendBanner(chatID, "rules")
		rt.showRules(chatID, lang)
	case strings.HasPrefix(data, "join:continue:"):
		// Continue past a join gate whose membership check itself
		// failed. Only honoured with the server-side grant issued
		// at that moment; a forged callback re-runs the gate.
		dest := strings.TrimPrefix(data, "join:continue:")
		rt.answerCallback(cb.ID, "")
		if !consumeJoinBypass(rt.bot.Token, userID, dest) {
			switch dest {
			case "menu:trial":
				rt.showTrial(chatID, lang, u)
			case "menu:panel":
				rt.showPanel(chatID, lang, u)
			default:
				rt.showProfiles(chatID, lang, "buy")
			}
			return
		}
		// One-shot pass: temporarily treat the gate as satisfied by
		// going straight to the destination screen with the gate
		// skipped via a short-lived re-grant consumed there.
		grantJoinBypass(rt.bot.Token, userID, "pass:"+dest)
		switch dest {
		case "menu:trial":
			rt.showTrial(chatID, lang, u)
		case "menu:panel":
			rt.showPanel(chatID, lang, u)
		default:
			rt.showProfiles(chatID, lang, "buy")
		}
	case data == "menu:section:dns" || data == "menu:section:panel":
		u.clearSession()
		rt.answerCallback(cb.ID, "")
		section := menuSectionDNS
		if data == "menu:section:panel" {
			section = menuSectionPanel
		}
		// Switching sections edits the same message in place
		// (presentHTML via the callback's edit target).
		rt.showSectionMenu(chatID, lang, userID, section, "")
	case data == "menu:mypanels":
		rt.answerCallback(cb.ID, "")
		rt.showMyPanels(chatID, lang, u)
	case data == "menu:paneltrial":
		rt.answerCallback(cb.ID, "")
		rt.showPanelTrial(chatID, lang, u)
	case data == "menu:buy":
		rt.answerCallback(cb.ID, "")
		rt.sendBanner(chatID, "buy")
		rt.showProfiles(chatID, lang, "buy")
	case data == "menu:subs":
		rt.answerCallback(cb.ID, "")
		rt.showSubscriptions(chatID, lang, userID)
	case data == "menu:servers":
		rt.answerCallback(cb.ID, "")
		rt.showServerStatus(chatID, lang)
	case data == "menu:faq" || data == "menu:faq:dns" || data == "menu:faq:panel":
		rt.answerCallback(cb.ID, "")
		rt.sendBanner(chatID, "faq")
		rt.showSectionFAQ(chatID, lang, strings.TrimPrefix(data, "menu:faq:"))
	case data == "menu:education" || data == "menu:education:dns" || data == "menu:education:panel":
		rt.answerCallback(cb.ID, "")
		rt.sendBanner(chatID, "education")
		rt.showSectionEducation(chatID, lang, strings.TrimPrefix(data, "menu:education:"))
	case strings.HasPrefix(data, "edu:"):
		rt.answerCallback(cb.ID, "")
		idx, _ := strconv.Atoi(strings.TrimPrefix(data, "edu:"))
		rt.showEducationItem(chatID, lang, idx)
	case strings.HasPrefix(data, "custom:"):
		rt.answerCallback(cb.ID, "")
		idx, _ := strconv.Atoi(strings.TrimPrefix(data, "custom:"))
		if idx >= 0 && idx < len(rt.shop().CustomButtons) {
			cb2 := rt.shop().CustomButtons[idx]
			if cb2.Enabled && cb2.Text != "" {
				rt.presentHTML(chatID, sbEsc(cb2.Text), inlineKeyboard(sbMainRow(lang)))
			}
		}
	case strings.HasPrefix(data, "order:resend:"):
		rt.answerCallback(cb.ID, "")
		rt.startResendReceipt(chatID, lang, u, strings.TrimPrefix(data, "order:resend:"))
	case data == "menu:orders":
		rt.answerCallback(cb.ID, "")
		rt.showOrders(chatID, lang, userID)
	case data == "menu:renew":
		rt.answerCallback(cb.ID, "")
		rt.sendBanner(chatID, "renew")
		rt.showRenewPick(chatID, lang, userID)
	case data == "menu:renewprofiles":
		rt.answerCallback(cb.ID, "")
		if u.Session.Kind == "renewal" && u.Session.PanelClientID != "" {
			rt.showProfiles(chatID, lang, "renewal")
		} else {
			rt.showRenewPick(chatID, lang, userID)
		}
	case data == "menu:link":
		rt.answerCallback(cb.ID, "")
		rt.showLink(chatID, lang, u)
	case data == "menu:support":
		rt.answerCallback(cb.ID, "")
		rt.sendBanner(chatID, "support")
		rt.showSupport(chatID, lang, u)
	case data == "menu:trial":
		rt.answerCallback(cb.ID, "")
		rt.sendBanner(chatID, "trial")
		rt.showTrial(chatID, lang, u)
	case strings.HasPrefix(data, "trial:start"):
		nonce := strings.TrimPrefix(data, "trial:start:")
		if u.SessionState != "trial_offer" || nonce == data || nonce == "" || nonce != u.Session.TrialNonce {
			rt.answerCallback(cb.ID, sbTr(lang, "stale_button"))
			rt.showTrial(chatID, lang, u)
			return
		}
		// Terms must not have changed since the offer was shown.
		profile, days, quota := rt.trialTerms()
		if !rt.cfg.TrialEnabled || profile != u.Session.TrialProfile || days != u.Session.TrialDays || quota != u.Session.TrialQuotaGB {
			rt.answerCallback(cb.ID, sbTr(lang, "stale_button"))
			rt.showTrial(chatID, lang, u)
			return
		}
		rt.answerCallback(cb.ID, "")
		u.clearSession()
		rt.finishTrial(chatID, lang, cb.From)
	case data == "menu:admin":
		rt.answerCallback(cb.ID, "")
		rt.showAdmin(chatID, lang, userID)
	case strings.HasPrefix(data, "profile:"):
		profile := sbGamingProfile(strings.TrimPrefix(data, "profile:"))
		if len(rt.plansForProfile(profile)) == 0 {
			rt.answerCallback(cb.ID, sbTr(lang, "plan_unavailable"))
			rt.showProfiles(chatID, lang, "buy")
			return
		}
		rt.answerCallback(cb.ID, "")
		u.SessionState = "selecting_plan"
		u.Session = salesBotSession{Kind: "new", Profile: profile}
		rt.showVariants(chatID, lang, "buy", profile)
	case strings.HasPrefix(data, "rprofile:"):
		rt.answerCallback(cb.ID, "")
		profile := sbGamingProfile(strings.TrimPrefix(data, "rprofile:"))
		if u.Session.Kind != "renewal" || u.Session.PanelClientID == "" {
			rt.showRenewPick(chatID, lang, userID)
			return
		}
		if len(rt.plansForProfile(profile)) == 0 {
			rt.showProfiles(chatID, lang, "renewal")
			return
		}
		u.Session.Profile = profile
		u.SessionState = "selecting_renew_plan"
		rt.showVariants(chatID, lang, "renewal", profile)
	case strings.HasPrefix(data, "plan:"):
		plan, ok := rt.planByID(strings.TrimPrefix(data, "plan:"))
		rt.answerCallback(cb.ID, "")
		if !ok {
			rt.presentHTML(chatID, sbTr(lang, "plan_unavailable"), inlineKeyboard(sbMainRow(lang)))
			rt.showProfiles(chatID, lang, "buy")
			return
		}
		// Straight to the summary: buying asks for no personal info.
		u.Session = salesBotSession{Kind: "new", Profile: plan.ProfilePlan, PlanID: plan.ID}
		rt.askConfirm(chatID, lang, u, plan)
	case strings.HasPrefix(data, "renewsub:"):
		clientID := strings.TrimPrefix(data, "renewsub:")
		rt.answerCallback(cb.ID, "")
		sub, ok := rt.state.Subscriptions[clientID]
		if !ok || sub.TelegramUserID != userID || rt.clientFor(sub) == nil {
			rt.presentHTML(chatID, sbTr(lang, "no_subs"), inlineKeyboard(sbMainRow(lang)))
			return
		}
		u.SessionState = "selecting_renew_plan"
		u.Session = salesBotSession{Kind: "renewal", PanelClientID: clientID}
		rt.showProfiles(chatID, lang, "renewal")
	case strings.HasPrefix(data, "renewplan:"):
		plan, ok := rt.planByID(strings.TrimPrefix(data, "renewplan:"))
		rt.answerCallback(cb.ID, "")
		if !ok || u.Session.PanelClientID == "" {
			rt.presentHTML(chatID, sbTr(lang, "order_expired"), inlineKeyboard(sbMainRow(lang)))
			return
		}
		u.Session.Kind = "renewal"
		u.Session.Profile = plan.ProfilePlan
		u.Session.PlanID = plan.ID
		u.Session.ReceiptText, u.Session.ReceiptFileID, u.Session.ReceiptKind = "", "", ""
		u.Session.Nonce = ""
		rt.askConfirm(chatID, lang, u, plan)
	case data == "editorder":
		rt.answerCallback(cb.ID, "")
		mode := "buy"
		if u.Session.Kind == "renewal" && u.Session.PanelClientID != "" {
			mode = "renewal"
		}
		keep := salesBotSession{Kind: u.Session.Kind, PanelClientID: u.Session.PanelClientID}
		u.Session = keep
		u.SessionState = "selecting_plan"
		rt.showProfiles(chatID, lang, mode)
	case strings.HasPrefix(data, "pay:"):
		rt.payOrder(chatID, lang, u, cb)
	case data == "receipt:send":
		if u.SessionState == "awaiting_receipt" {
			rt.answerCallback(cb.ID, "")
			rt.showReceiptPrompt(chatID, lang)
		} else {
			rt.answerCallback(cb.ID, sbTr(lang, "stale_button"))
			rt.showMenu(chatID, lang, userID, "")
		}
	case data == "cancel":
		u.clearSession()
		rt.answerCallback(cb.ID, sbTr(lang, "cancel"))
		rt.presentHTML(chatID, sbTr(lang, "cancelled"), inlineKeyboard(sbMainRow(lang)))
	case data == "confirm" || strings.HasPrefix(data, "confirm:"):
		rt.answerCallback(cb.ID, sbTr(lang, "stale_button"))
		u.clearSession()
		rt.showMenu(chatID, lang, userID, "")
	case strings.HasPrefix(data, "order:approve:") || strings.HasPrefix(data, "order:reject:") ||
		strings.HasPrefix(data, "ord:rj:") || strings.HasPrefix(data, "order:receipt:"):
		rt.decideOrder(chatID, cb, data)
	case data == "guide":
		rt.answerCallback(cb.ID, "")
		rt.presentHTML(chatID, sbTr(lang, "guide_title")+"\n"+rt.sbTrNoPassword(lang, "guide_steps"),
			inlineKeyboard(
				[]map[string]any{kbButton(sbTr(lang, "menu_subs"), "menu:subs"),
					kbButton(sbTr(lang, "menu_support"), "menu:support")},
				sbMainRow(lang),
			))
	case strings.HasPrefix(data, "adm:"):
		if !rt.isAdmin(userID) {
			rt.answerCallback(cb.ID, sbTr(lang, "admin_only"))
			return
		}
		rt.answerCallback(cb.ID, "")
		rt.adminAction(chatID, lang, userID, data)
	default:
		// Unknown/legacy button (info:skip, receipt:skip, …): never
		// act on it; show the current menu with a short toast.
		rt.answerCallback(cb.ID, sbTr(lang, "stale_button"))
		u.clearSession()
		rt.showMenu(chatID, lang, userID, "")
	}
}

func (rt *salesBotRuntime) showRenewPick(chatID int64, lang string, userID int64) {
	subs := rt.ownSubscriptions(userID)
	if len(subs) == 0 {
		rt.presentHTML(chatID, sbTr(lang, "no_subs"), inlineKeyboard(
			[]map[string]any{kbButton(sbTr(lang, "menu_buy"), "menu:buy")},
			sbMainRow(lang),
		))
		return
	}
	lines := []string{sbTr(lang, "renew_pick"), ""}
	rows := make([][]map[string]any, 0, len(subs)+1)
	for _, sub := range subs {
		client := rt.clientFor(sub)
		if client == nil {
			continue
		}
		lines = append(lines, rt.subscriptionCard(lang, sub, client), "")
		rows = append(rows, []map[string]any{kbButton(
			sbTr(lang, "menu_renew")+" · "+sbProfileLabel(sub.Profile, lang)+" · "+sbFmtDate(sub.ExpiresAt),
			"renewsub:"+sub.PanelClientID)})
	}
	rows = append(rows, sbBackCancelRow(lang, "menu:main"))
	rt.presentHTML(chatID, strings.Join(lines, "\n"), inlineKeyboard(rows...))
}

// --- orders ----------------------------------------------------------------------------

// payOrder is the summary's confirm-&-pay tap: it opens the
// card-to-card screen. With a receipt already attached (legacy
// confirm after a price change) it registers the order instead.
// A re-tap after registration just re-shows the waiting card.
func (rt *salesBotRuntime) payOrder(chatID int64, lang string, u *salesBotUser, cb *tgCallback) {
	nonce := strings.TrimPrefix(cb.Data, "pay:")
	rt.answerCallback(cb.ID, "")
	if u.SessionState != "awaiting_confirm" || nonce == "" || nonce != u.Session.Nonce {
		rt.presentHTML(chatID, sbTr(lang, "stale_button"), inlineKeyboard(sbMainRow(lang)))
		return
	}
	if nonce != "" {
		for _, o := range rt.state.Orders {
			if o.DedupeKey == nonce {
				rt.presentHTML(chatID, sbTr(lang, "order_placed"), inlineKeyboard(
					[]map[string]any{kbButton(sbTr(lang, "menu_subs"), "menu:subs")},
					sbMainRow(lang),
				))
				return
			}
		}
	}
	plan, ok := rt.sessionPlan(u)
	if !ok {
		u.clearSession()
		rt.presentHTML(chatID, sbTr(lang, "order_expired"), inlineKeyboard(sbMainRow(lang)))
		rt.showProfiles(chatID, lang, "buy")
		return
	}
	if u.Session.ReceiptText != "" || u.Session.ReceiptFileID != "" {
		rt.createOrder(chatID, lang, u)
		return
	}
	// Shop layer: a zero due (100% code) provisions at once; when the
	// wallet can cover it or online payment is configured, the buyer
	// picks how to pay. Card-only shops keep the original screen.
	if rt.payChoiceNeeded(u, plan) {
		rt.showPayChoice(chatID, lang, u, plan)
		return
	}
	u.Session.PayMethod = "card"
	rt.showPayment(chatID, lang, u, plan)
}

func (rt *salesBotRuntime) sessionPlan(u *salesBotUser) (service.SalesPlan, bool) {
	switch u.SessionState {
	case "awaiting_confirm", "awaiting_receipt":
		return rt.planByID(u.Session.PlanID)
	}
	return service.SalesPlan{}, false
}

// createOrder registers the pending order once a receipt is in.
// The session nonce dedupes double submissions; a price/terms move
// since the summary re-asks confirmation at the live terms (the
// receipt stays attached).
func (rt *salesBotRuntime) createOrder(chatID int64, lang string, u *salesBotUser) {
	// Round 81: pause enforced at creation, not only on menus.
	if rt.salesPaused(false) && !rt.isAdmin(u.ID) {
		u.clearSession()
		rt.showPaused(chatID, lang)
		return
	}
	if rt.ws.ownNodeMissing() {
		u.clearSession()
		rt.presentHTML(chatID, ownNodeWarningText(lang), inlineKeyboard(sbMainRow(lang)))
		return
	}
	if u.Session.Nonce != "" {
		for _, o := range rt.state.Orders {
			if o.DedupeKey == u.Session.Nonce {
				u.clearSession()
				rt.presentHTML(chatID, fmt.Sprintf("%s\n\n%s: <code>%s</code>",
					sbTr(lang, "order_placed"), sbTr(lang, "order_code"),
					sbOrderCode(o.ID)), inlineKeyboard(
					[]map[string]any{kbButton(sbTr(lang, "menu_orders"), "menu:orders")},
					sbMainRow(lang),
				))
				return
			}
		}
	}
	plan, ok := rt.sessionPlan(u)
	if !ok {
		u.clearSession()
		rt.presentHTML(chatID, sbTr(lang, "order_expired"), inlineKeyboard(sbMainRow(lang)))
		rt.showProfiles(chatID, lang, "buy")
		return
	}
	sess := u.Session
	if (sess.ReceiptText == "" && sess.ReceiptFileID == "") || !sbValidCard(rt.cfg.CardNumber) || !sbValidPlan(plan) {
		rt.presentHTML(chatID, sbTr(lang, "card_missing"), inlineKeyboard(sbMainRow(lang)))
		return
	}
	if sess.Kind == "renewal" {
		sub, ok := rt.state.Subscriptions[sess.PanelClientID]
		if !ok || sub.TelegramUserID != u.ID || rt.clientFor(sub) == nil {
			u.clearSession()
			rt.presentHTML(chatID, sbTr(lang, "no_subs"), inlineKeyboard(sbMainRow(lang)))
			return
		}
		for _, o := range rt.state.Orders {
			if o.Kind == "renewal" && o.PanelClientID == sess.PanelClientID && (o.Status == "pending" || o.Status == "provisioning" || o.Status == "awaiting_payment") {
				u.clearSession()
				rt.presentHTML(chatID, sbTr(lang, "duplicate_order"), inlineKeyboard(sbMainRow(lang)))
				return
			}
		}
	}
	rt.expireAwaitingPayments()
	if limit := rt.pendingLimit(); limit > 0 && rt.pendingOrderCount(u.ID) >= limit {
		u.clearSession()
		rt.presentHTML(chatID, sbTr(lang, "duplicate_order"), inlineKeyboard(sbMainRow(lang)))
		return
	}
	receiptSum := sha256.Sum256([]byte(sess.ReceiptKind + "|" + sess.ReceiptFileID + "|" + strings.TrimSpace(sess.ReceiptText)))
	receiptHash := hex.EncodeToString(receiptSum[:])
	for _, o := range rt.state.Orders {
		if o.ReceiptHash == receiptHash && o.Status != "rejected" {
			u.Session.ReceiptText, u.Session.ReceiptFileID, u.Session.ReceiptKind = "", "", ""
			u.SessionState = "awaiting_receipt"
			rt.touchSession(u)
			rt.presentHTML(chatID, sbTr(lang, "receipt_reused"), inlineKeyboard([]map[string]any{kbButton(sbTr(lang, "cancel"), "cancel")}))
			return
		}
	}
	if sess.SnapPrice != plan.Price || sess.SnapDays != plan.Days || sess.SnapMonths != plan.Months ||
		sess.SnapQuotaGB != plan.TrafficGB || sess.SnapProfile != plan.ProfilePlan {
		u.Session.Nonce = sbRandomHex(16)
		_ = rt.sendHTML(chatID, sbTr(lang, "price_changed"), nil)
		rt.editMsgID = 0
		rt.askConfirm(chatID, lang, u, plan)
		return
	}
	kind := sess.Kind
	if kind != "renewal" {
		kind = "new"
		if rt.planStockExhausted(plan) {
			u.clearSession()
			rt.presentHTML(chatID, sbTr(lang, "plan_unavailable"), inlineKeyboard(sbMainRow(lang)))
			return
		}
	}
	quote := rt.quotePlanDiscount(u.ID, plan.Price, rt.couponDiscount(sess, plan.Price))
	discount := quote.Discount
	payMethod := "card"
	if sess.PayMethod == "wallet_card" {
		// Split wallet+card: the wallet share quoted on the card
		// screen is debited now, at order creation — but only if
		// the balance still yields exactly that share. If it moved
		// (spent/topped up meanwhile), the external amount on the
		// receipt no longer matches, so nothing is registered or
		// debited and the buyer picks how to pay again.
		due := plan.Price - discount
		if !rt.walletEnabled() || sess.WalletShare <= 0 || sess.WalletShare >= due ||
			splitWalletShare(u.WalletBalance, due) != sess.WalletShare {
			u.SessionState = "awaiting_confirm"
			u.Session.PayMethod, u.Session.WalletShare = "", 0
			u.Session.ReceiptText, u.Session.ReceiptFileID, u.Session.ReceiptKind = "", "", ""
			rt.touchSession(u)
			_ = rt.sendHTML(chatID, shopText(lang,
				"⚠️ موجودی کیف پول از وقتی سهم‌ها را دیدید تغییر کرده؛ سفارش ثبت و مبلغی کم نشد. روش پرداخت را دوباره انتخاب کنید. اگر مبلغی کارت‌به‌کارت کرده‌اید، به پشتیبانی پیام بدهید.",
				"⚠️ Your wallet balance changed since the shares were quoted; no order was registered and nothing was deducted. Choose how to pay again. If you already transferred money, message support."), nil)
			rt.editMsgID = 0
			rt.showPayChoice(chatID, lang, u, plan)
			return
		}
		payMethod = "wallet_card"
	}
	order := &salesBotOrder{
		ID: sbRandomHex(12), Kind: kind, TelegramUserID: u.ID, Username: u.Username,
		PlanID: plan.ID, Profile: plan.ProfilePlan,
		Price: plan.Price - discount, ListPrice: plan.Price,
		DiscountCode: map[bool]string{true: sess.CouponCode}[quote.CouponApplied], DiscountAmount: discount,
		FirstBuyReserved: quote.FirstBuyReserved,
		PayMethod:        payMethod,
		Days:             plan.Days, Months: plan.Months, QuotaGB: plan.TrafficGB, TrafficReset: plan.TrafficReset,
		MaxClients:    plan.EffectiveMaxClients(rt.ws.salesScope != ""),
		ReceiptText:   sess.ReceiptText,
		ReceiptFileID: sess.ReceiptFileID, ReceiptKind: sess.ReceiptKind,
		Status: "pending", PanelClientID: sess.PanelClientID,
		DedupeKey: sess.Nonce, ReceiptHash: receiptHash,
		CreatedAt: rt.now, UpdatedAt: rt.now,
	}
	rt.state.Orders[order.ID] = order
	rt.countCouponUse(order)
	if payMethod == "wallet_card" && !rt.debitWalletShare(u, order, order.Price) {
		rt.releaseCouponUse(order)
		delete(rt.state.Orders, order.ID)
		u.clearSession()
		rt.saveState()
		rt.presentHTML(chatID, checkoutErrText(lang, "wallet_low"), inlineKeyboard(sbMainRow(lang)))
		return
	}
	u.clearSession()
	if err := rt.saveState(); err != nil {
		rt.discardOrderAfterFailedStart(order)
		rt.noteError("subscription receipt save failed: %v", err)
		rt.presentHTML(chatID, checkoutErrText(lang, "receipt_save_failed"),
			inlineKeyboard(sbMainRow(lang)))
		return
	}
	text := fmt.Sprintf("%s\n\n%s: <code>%s</code>",
		sbTr(lang, "order_placed"), sbTr(lang, "order_code"),
		sbOrderCode(order.ID))
	if !rt.notifyAdminOrder(order) {
		text += "\n\n" + receiptNotifyWarning(lang)
	}
	rt.markEffect("receipt")
	rt.presentHTML(chatID, text, inlineKeyboard(
		[]map[string]any{kbButton(sbTr(lang, "menu_orders"), "menu:orders")},
		sbMainRow(lang),
	))
}

// orderSplitAdminLines renders a split order's shares for the
// admin (fa): total, wallet share already debited, external share
// the receipt/gateway must cover. Empty for non-split orders.
func orderSplitAdminLines(order *salesBotOrder) []string {
	if order.WalletUsed <= 0 || order.WalletUsed >= order.Price {
		return nil
	}
	return []string{
		fmt.Sprintf("👛 سهم کیف پول (کم شده): <b>%s</b>", sbFormatPrice(order.WalletUsed, "fa")),
		fmt.Sprintf("💳 سهم بیرونی (رسید/آنلاین): <b>%s</b>", sbFormatPrice(orderExternalDue(order), "fa")),
	}
}

func payMethodLabelFA(payMethod string) string {
	switch payMethod {
	case "wallet_online":
		return "ترکیبی: کیف پول + آنلاین"
	case "wallet_card":
		return "ترکیبی: کیف پول + کارت‌به‌کارت"
	case "wallet":
		return "کیف پول"
	case "online":
		return "آنلاین"
	case "card":
		return "کارت‌به‌کارت"
	case "free":
		return "رایگان"
	}
	return payMethod
}

// receiptNotifyWarning is appended to the buyer's confirmation
// when the order+receipt are safely stored (visible in the web
// panel queue) but no Telegram alert could be delivered to an
// admin — never claim the admin saw it.
func receiptNotifyWarning(lang string) string {
	return shopText(lang,
		"⚠️ رسید و سفارش شما ثبت شد و در صف بررسی فروشنده هست، ولی اعلان تلگرام به مدیر ارسال نشد. برای پیگیری سریع‌تر، کد سفارش را به پشتیبانی همین ربات بفرستید.",
		"⚠️ Your receipt and order are registered in the seller's review queue, but the Telegram alert to the admin could not be sent. For a faster follow-up, send the order code to this bot's support.")
}

// notifyAdminOrder alerts every admin target about a pending order.
// It returns false when no target exists or every send failed
// immediately (queued sends count as handed off; a flush failure
// is logged). The receipt photo/document itself is sent right
// after the card so the admin sees the fish in the bot at once,
// not only behind the «مشاهده رسید» button.
func (rt *salesBotRuntime) notifyAdminOrder(order *salesBotOrder) bool {
	buyer := sbEsc(rt.admUserLabel(order.Username, "fa"))
	title := "🧾 <b>سفارش جدید اشتراک</b>"
	if order.Kind == "renewal" {
		title = "🧾 <b>سفارش تمدید اشتراک</b>"
	}
	if order.Kind == "topup" {
		title = "👛 <b>درخواست شارژ کیف پول</b>"
	}
	if order.Kind == "panel" {
		title = "🖥 <b>سفارش خرید پنل</b>"
	}
	if order.Kind == "panel_wallet" {
		title = "🖥 <b>درخواست شارژ پنل</b>"
	}
	lines := []string{
		title, "",
		"کد سفارش: <code>" + sbOrderCode(order.ID) + "</code>",
		"👤 خریدار: " + buyer,
		fmt.Sprintf("%s پلن: <b>%s</b> · %s · %s", sbProfileIcon(order.Profile),
			sbEsc(sbProfileLabel(order.Profile, "fa")),
			sbDurationText(order.Months, order.Days, "fa"), sbQuotaText(order.QuotaGB, "fa")),
		"💰 مبلغ: <b>" + sbFormatPrice(order.Price, "fa") + "</b>",
	}
	if order.DiscountAmount > 0 {
		lines = append(lines, fmt.Sprintf("🎟 کد تخفیف %s: −%s (قیمت اصلی %s)",
			sbEsc(order.DiscountCode), sbFormatPrice(order.DiscountAmount, "fa"),
			sbFormatPrice(order.ListPrice, "fa")))
	}
	if order.PayMethod != "" && order.PayMethod != "card" {
		lines = append(lines, "💳 پرداخت: "+sbEsc(payMethodLabelFA(order.PayMethod)))
	}
	lines = append(lines, orderSplitAdminLines(order)...)
	rows := [][]map[string]any{}
	if order.ReceiptFileID != "" {
		lines = append(lines, "🧾 رسید: عکس/فایل پیوست")
		rows = append(rows, []map[string]any{kbButton("🧾 مشاهده رسید", "order:receipt:"+order.ID)})
	}
	if order.ReceiptText != "" {
		lines = append(lines, "🧾 رسید: "+sbEsc(sbTruncateRunes(order.ReceiptText, 500)))
	}
	if order.ReceiptData != "" {
		lines = append(lines, "🧾 رسید: عکس در پنل مدیر (بخش سفارش‌ها) قابل مشاهده است")
	}
	rows = append(rows, []map[string]any{
		kbButton("✅ تأیید و ارسال اشتراک", "order:approve:"+order.ID),
		kbButton("❌ رد سفارش", "order:reject:"+order.ID),
	}, []map[string]any{
		kbButton("🧾 سفارش‌های در انتظار", "adm:pending"),
		kbButton("👑 مدیریت", "adm:home"),
	})
	targets := rt.alertTargets()
	notified := false
	for _, target := range targets {
		var kb any
		if rt.isAdmin(target) {
			kb = inlineKeyboard(rows...)
		}
		if err := rt.sendHTML(target, strings.Join(lines, "\n"), kb); err == nil {
			notified = true
		}
		if order.ReceiptFileID != "" {
			if err := rt.sendMedia(target, order.ReceiptKind, order.ReceiptFileID,
				"🧾 رسید سفارش "+sbOrderCode(order.ID)); err == nil {
				notified = true
			}
		}
	}
	if !notified {
		rt.noteError("order %s receipt alert not delivered (targets=%d)", sbOrderCode(order.ID), len(targets))
	}
	// Card review mode "none": no human check — approve right away
	// through the same decision path as the admin button.
	if rt.shop().CardReviewMode == "none" && !rt.autoApproving &&
		order.Status == "pending" && (order.PayMethod == "card" || order.PayMethod == "wallet_card") &&
		orderHasReceipt(order) {
		rt.autoApproving = true
		wasPanel := rt.panelAdmin
		rt.panelAdmin = true
		cb := &tgCallback{ID: "auto", From: &tgUser{ID: rt.managerChatID()}}
		rt.decideOrder(rt.managerChatID(), cb, "order:approve:"+order.ID)
		rt.panelAdmin = wasPanel
		rt.autoApproving = false
	}
	return notified
}

// sendOrderRejected tells the buyer the ready-made reason + order
// code and offers a fresh-receipt button.
func (rt *salesBotRuntime) sendOrderRejected(order *salesBotOrder, lang string) {
	lines := []string{sbTr(lang, "order_rejected"),
		fmt.Sprintf("%s: <code>%s</code>", sbTr(lang, "order_code"),
			sbOrderCode(order.ID))}
	if label := sbRejectReasonLabel(order.RejectReason, lang); label != "" {
		lines = append(lines, fmt.Sprintf("%s: %s",
			sbTr(lang, "reject_reason"), sbEsc(label)))
	}
	if order.WalletUsed > 0 && order.WalletRefunded {
		lines = append(lines, fmt.Sprintf("👛 %s: <b>%s</b>",
			shopText(lang, "سهم کیف پول به موجودی شما برگشت", "Wallet share returned to your balance"),
			sbFormatPrice(order.WalletUsed, lang)))
	}
	if order.ExternalRefunded && orderExternalDue(order) > 0 {
		lines = append(lines, fmt.Sprintf("💳 %s: <b>%s</b>",
			shopText(lang, "مبلغ پرداخت‌شده به کیف پول شما برگشت", "Paid amount returned to your wallet"),
			sbFormatPrice(orderExternalDue(order), lang)))
	}
	_ = rt.sendHTML(order.TelegramUserID, strings.Join(lines, "\n"),
		inlineKeyboard(
			[]map[string]any{kbButton(sbTr(lang, "resend_receipt"),
				"order:resend:"+order.ID)},
			[]map[string]any{kbButton(sbTr(lang, "menu_support"), "menu:support")},
			sbMainRow(lang),
		))
}

func (rt *salesBotRuntime) decideOrder(chatID int64, cb *tgCallback, data string) {
	adminID := cb.From.ID
	lang := rt.langOf(adminID)
	reason := ""
	var action, orderID string
	if strings.HasPrefix(data, "ord:rj:") {
		parts := strings.Split(data, ":")
		if len(parts) != 4 {
			rt.answerCallback(cb.ID, "")
			return
		}
		action, orderID = "reject", parts[2]
		reason = sbRejectPicker[parts[3]]
		if reason == "" {
			rt.answerCallback(cb.ID, "")
			return
		}
	} else {
		parts := strings.SplitN(data, ":", 3)
		if len(parts) != 3 {
			rt.answerCallback(cb.ID, "")
			return
		}
		action, orderID = parts[1], parts[2]
	}
	if !rt.isAdmin(adminID) {
		rt.answerCallback(cb.ID, sbTr(lang, "admin_only"))
		return
	}
	rt.answerCallback(cb.ID, "")
	var messageID int64
	if cb.Message != nil {
		messageID = cb.Message.MessageID
	}
	notify := func(text string) {
		rt.editChatID, rt.editMsgID = chatID, messageID
		rt.presentHTML(chatID, sbEsc(text), inlineKeyboard(
			[]map[string]any{
				kbButton(admText(lang, "🧾 سفارش‌های در انتظار", "🧾 Pending orders"), "adm:pending"),
				kbButton(admText(lang, "👑 مدیریت", "👑 Admin"), "adm:home"),
			}))
	}
	order, ok := rt.state.Orders[orderID]
	if !ok {
		_ = rt.send(chatID, "سفارش پیدا نشد.", nil)
		return
	}
	if action != "approve" && action != "reject" && action != "receipt" {
		notify("ℹ️ این دکمه معتبر نیست.")
		return
	}
	if action == "receipt" {
		if order.ReceiptFileID != "" {
			_ = rt.sendMedia(chatID, order.ReceiptKind, order.ReceiptFileID, "🧾 رسید سفارش")
		} else if order.ReceiptText != "" {
			_ = rt.send(chatID, "🧾 رسید سفارش:\n"+sbTruncateRunes(order.ReceiptText, 1000), nil)
		} else {
			_ = rt.send(chatID, "رسیدی برای این سفارش ثبت نشده است.", nil)
		}
		return
	}
	if order.Status == "provisioning" && action == "reject" {
		// Provisioning may already have created/extended the
		// subscription before a crash; rejecting now would orphan a
		// paid account. Approve again to finish it idempotently.
		notify("ℹ️ این سفارش در حال ساخت است؛ برای تکمیل، دوباره «تأیید» را بزنید.")
		return
	}
	if action == "reject" && rt.ws.panelOrderPartiallySettled(order) {
		// Round 16: part of this panel order already landed
		// (term/caps extended or wallet credited) before a later
		// settle step failed. Rejecting would refund the buyer
		// AND keep the extension/credit. Approve again to
		// finish it idempotently.
		notify("ℹ️ بخشی از این سفارش پنل قبلاً اعمال شده است؛ رد کردن آن هم پول را برمی‌گرداند هم تمدید/شارژ را نگه می‌دارد. برای تکمیل، دوباره «تأیید» را بزنید.")
		return
	}
	if order.Status != "pending" && order.Status != "provisioning" &&
		order.Status != "awaiting_payment" {
		notify("ℹ️ این سفارش قبلاً بررسی شده است.")
		return
	}
	// Round 76 (parity with Python admin_decide): an extra admin
	// is an order/ticket operator, not a money owner. They must
	// not approve their own order, nor manually approve a
	// non-card / unpaid online order -- that minted wallet
	// balance, subscriptions and panel credit with no payment.
	// Main admin keeps the manual-settle rescue path.
	if action == "approve" && !rt.isMainAdmin(adminID) &&
		(order.TelegramUserID == adminID ||
			order.Status == "awaiting_payment" ||
			(order.PayMethod != "card" &&
				order.PayMethod != "wallet_card")) {
		notify("ℹ️ ادمین اضافه نمی‌تواند این سفارش را تأیید کند؛ تأیید آن با مدیر اصلی است.")
		return
	}
	if order.Kind == "renewal" {
		sub, ok := rt.state.Subscriptions[order.PanelClientID]
		if !ok || sub.TelegramUserID != order.TelegramUserID || rt.clientFor(sub) == nil {
			order.Status = "rejected"
			order.RejectReason = "other"
			order.DecidedBy = rt.decidedBy(adminID)
			order.DecidedAt = rt.now
			order.UpdatedAt = rt.now
			rt.releaseCouponUse(order)
			rt.refundPaidOrder(order)
			rt.saveState()
			buyerLang := rt.langOf(order.TelegramUserID)
			rt.sendOrderRejected(order, buyerLang)
			notify("❌ اشتراک تمدیدی پیدا نشد؛ سفارش رد شد و به خریدار اطلاع داده شد.")
			return
		}
	}
	// Round 82: approval is the last gate before provisioning, so
	// a new order that reached pending without holding a stock
	// slot (resend after rejection took the last slot, a lowered
	// cap, legacy rows) must not provision past the plan's stock
	// limit. The order itself is not counted and renewals are
	// exempt; a provisioning retry already holds its slot (and
	// may have created the client), so it always finishes. The
	// order stays pending — the admin can reject/refund it or
	// raise the cap and approve again.
	if action == "approve" && order.Status != "provisioning" &&
		rt.orderStockExhausted(order) {
		notify("ℹ️ موجودی این پلن تمام شده است؛ سفارش همچنان در انتظار بررسی است و اشتراکی ساخته نشد. برای رد و برگرداندن مبلغ، «رد سفارش» را بزنید یا سقف موجودی پلن را بیشتر کنید.")
		return
	}
	buyerLang := rt.langOf(order.TelegramUserID)
	if action == "reject" && reason == "" {
		// Ready-made reason picker; nothing is rejected yet.
		rows := [][]map[string]any{}
		for _, pick := range []string{"1", "2", "3", "4", "5"} {
			rows = append(rows, []map[string]any{kbButton(
				sbRejectReasonLabel(sbRejectPicker[pick], "fa"),
				"ord:rj:"+order.ID+":"+pick)})
		}
		rows = append(rows, []map[string]any{
			kbButton("🧾 سفارش‌های در انتظار", "adm:pending"),
			kbButton("👑 مدیریت", "adm:home")})
		rt.editChatID, rt.editMsgID = chatID, messageID
		rt.presentHTML(chatID, fmt.Sprintf(
			"❌ <b>رد سفارش %s</b>\n\nدلیل رد را انتخاب کنید؛ همان دلیل برای خریدار ارسال می‌شود و می‌تواند رسید جدید بفرستد.",
			sbOrderCode(order.ID)), inlineKeyboard(rows...))
		return
	}
	if action == "reject" {
		order.Status = "rejected"
		order.RejectReason = reason
		order.DecidedBy = rt.decidedBy(adminID)
		order.DecidedAt = rt.now
		order.UpdatedAt = rt.now
		rt.releaseCouponUse(order)
		refunded := rt.refundPaidOrder(order)
		rt.saveState()
		rt.sendOrderRejected(order, buyerLang)
		if refunded > 0 {
			notify("❌ سفارش رد شد و مبلغ پرداختی به کیف پول خریدار برگشت.")
		} else {
			notify("❌ سفارش رد شد.")
		}
		return
	}
	// Admin approval means the external share was verified (card
	// receipt checked, or an online payment settled manually when
	// the callback could not complete): mark it paid so a later
	// rejection after a provisioning failure refunds both shares.
	if !order.Paid {
		order.Paid = true
		order.PaidAt = rt.now
	}
	if isPanelOrderKind(order.Kind) {
		order.DecidedBy = rt.decidedBy(adminID)
		order.DecidedAt = rt.now
		order.UpdatedAt = rt.now
		rt.saveState()
		if err := rt.settlePaidOrder(order); err != nil {
			notify("⚠️ فعال‌سازی/شارژ پنل ناموفق بود؛ سفارش همچنان در انتظار بررسی است.")
			return
		}
		notify("✅ سفارش پنل تأیید و انجام شد.")
		return
	}
	if order.Kind == "topup" {
		// Wallet charge: approval credits the wallet, nothing is
		// provisioned. The credit and the status flip save together.
		// Round 20: credit FIRST — a refused walletMove keeps
		// the order pending for admin review instead of
		// approving a charge that never landed.
		if _, ok := rt.walletMove(order.TelegramUserID, order.Price, "topup_card", order.ID); !ok {
			order.Status = "pending"
			order.MoneyPending = true
			order.UpdatedAt = rt.now
			rt.saveState()
			notify("⚠️ شارژ کیف پول انجام نشد؛ سفارش همچنان در انتظار بررسی است و مبلغی به کیف پول خریدار اضافه نشده است.")
			return
		}
		order.Status = "approved"
		order.MoneyPending = false
		order.Paid = true
		order.PaidAt = rt.now
		order.DecidedBy = rt.decidedBy(adminID)
		order.DecidedAt = rt.now
		order.UpdatedAt = rt.now
		rt.afterOrderApproved(order)
		rt.saveState()
		rt.notifyWalletCredited(order)
		notify("✅ کیف پول خریدار شارژ شد.")
		return
	}
	// Claim first (durable) so a double-tap or a crash mid-provision
	// cannot create/extend twice; provisioning itself is retry-safe.
	order.Status = "provisioning"
	order.UpdatedAt = rt.now
	rt.saveState()
	client, err := rt.provisionOrder(order)
	if err != nil {
		order.Status = "pending"
		order.UpdatedAt = rt.now
		rt.saveState()
		_ = rt.send(chatID, "⚠️ ساخت اشتراک ناموفق بود؛ سفارش همچنان در انتظار بررسی است.", nil)
		return
	}
	var expiry int64
	if !client.ExpiresAt.IsZero() {
		expiry = client.ExpiresAt.Unix()
	}
	order.Status = "approved"
	order.PanelClientID = client.ID
	order.DecidedBy = rt.decidedBy(adminID)
	order.DecidedAt = rt.now
	order.UpdatedAt = rt.now
	sub, exists := rt.state.Subscriptions[client.ID]
	if !exists {
		sub = &salesBotSubscription{PanelClientID: client.ID, CreatedAt: rt.now}
		rt.state.Subscriptions[client.ID] = sub
	}
	sub.TelegramUserID = order.TelegramUserID
	sub.Profile = order.Profile
	sub.PlanID = order.PlanID
	sub.ExpiresAt = expiry
	sub.UpdatedAt = rt.now
	rt.applyReferralCommission(order)
	// Manual card approval runs the same post-approval hooks as
	// online settlement: cashback, trust channel, report group.
	rt.afterOrderApproved(order)
	rt.saveState()

	readyKey := "sub_ready"
	doneWord := "ساخته"
	if order.Kind == "renewal" {
		readyKey = "sub_renewed"
		doneWord = "تمدید"
	}
	delivered := rt.sendDelivery(order.TelegramUserID, buyerLang, readyKey,
		order.Profile, order.Months, order.Days, order.QuotaGB, sub, client) == nil
	text := "✅ سفارش تأیید و اشتراک " + doneWord + " شد."
	if delivered {
		text += " لینک برای خریدار ارسال شد."
	} else {
		text += " ارسال لینک به خریدار ناموفق بود."
	}
	notify(text)
}

// clampRenewalExpiry bounds a renewal's resulting expiry by the
// reseller panel's purchased duration (capAt; 0 = no cap, e.g.
// master scope or a lifetime panel). exp is the expiry the
// renewal would set (nil = leave unchanged, zero = lifetime);
// currentExpiry is the client's stored expiry (0 = lifetime).
// Round 62: a lifetime-plan renewal set zero unclamped, and a
// legacy lifetime/over-cap client renewing a timed plan kept
// its expiry via the nil path -- both outlived the panel.
func clampRenewalExpiry(exp *time.Time, currentExpiry, capAt int64) *time.Time {
	if capAt <= 0 {
		return exp
	}
	capTime := time.Unix(capAt, 0)
	if exp != nil {
		if exp.IsZero() || exp.After(capTime) {
			return &capTime
		}
		return exp
	}
	if currentExpiry == 0 || currentExpiry > capAt {
		return &capTime
	}
	return nil
}

// renewalQuotaGB is the traffic limit after a DNS renewal
// (round 80, host parity): current usage is preserved and the
// new plan volume is added to the remaining volume, i.e.
// quota = usage + max(0, oldLimit-usage) + planVolume. An
// unlimited side (0) stays unlimited: an unlimited plan, or
// unlimited remaining volume, is never capped by a renewal.
func renewalQuotaGB(oldLimitGB float64, usedBytes uint64, planGB float64) float64 {
	if oldLimitGB <= 0 || planGB <= 0 {
		return 0
	}
	usedGB := float64(usedBytes) / (1024 * 1024 * 1024)
	remaining := oldLimitGB - usedGB
	if remaining < 0 {
		remaining = 0
	}
	return usedGB + remaining + planGB
}

// provisionOrder creates or renews the panel subscription for an approved
// order. Retry-safe: a new order first searches for its note marker, a
// renewal checks whether the expiry already moved past the recorded
// pre-renewal expiry.
func (rt *salesBotRuntime) provisionOrder(order *salesBotOrder) (*database.Client, error) {
	// A pending legacy social/combined order provisions as gaming.
	order.Profile = sbGamingProfile(order.Profile)
	if rt.ws.ownNodeMissing() {
		// Defence in depth (round 18, Go4): a legacy pending
		// order approved after the shop lost its node must not
		// deliver a master-riding client. The order stays
		// pending for rejection/refund.
		return nil, fmt.Errorf("own-mode reseller has no serving node; add a node first (اول نود بزن)")
	}
	if rt.ws.clients == nil {
		return nil, fmt.Errorf("client service unavailable")
	}
	if order.Kind == "renewal" && order.PanelClientID != "" {
		before, err := rt.ws.clients.GetClient(order.PanelClientID)
		if err != nil {
			return nil, err
		}
		// Round 9 rechecks on the freshest record before anything
		// is extended or re-enabled: ownership must still match
		// this bot's scope (a client transferred to another
		// reseller, or to a reseller from master, is not this
		// bot's to renew), a suspended/disabled reseller panel
		// renews nothing, and the reseller caps (node, plan,
		// allocated traffic) must still admit the renewed quota.
		raw := before
		if rt.ws.db != nil {
			if r, err := rt.ws.db.GetClientRaw(order.PanelClientID); err == nil && r != nil {
				raw = r
			}
		}
		if raw.OwnerResellerID != rt.ws.salesScope {
			return nil, fmt.Errorf("subscription ownership changed")
		}
		// Round 80: the renewed quota preserves usage and adds
		// the plan volume to the remaining volume (see
		// renewalQuotaGB). A persisted pre-traffic snapshot makes
		// a retry recompute the same absolute quota; an order
		// already marked applied (legacy reset included) keeps
		// the current limit instead of gaining volume twice.
		quota := order.QuotaGB
		switch {
		case order.PreTrafficSnapshot:
			quota = renewalQuotaGB(order.PreTrafficLimitGB, order.PreTrafficUsedBytes, order.QuotaGB)
		case order.TrafficResetDone:
			quota = raw.TrafficLimitGB
		default:
			quota = renewalQuotaGB(raw.TrafficLimitGB, before.TrafficUsedBytes, order.QuotaGB)
		}
		var renewalCapAt int64
		if rt.ws.salesScope != "" && rt.ws.db != nil {
			unlock := lockResellerCaps(rt.ws.salesScope)
			defer unlock()
			reseller, err := rt.ws.db.GetReseller(rt.ws.salesScope)
			if err != nil || reseller == nil || !reseller.Enabled {
				return nil, fmt.Errorf("reseller unavailable")
			}
			if _, active := rt.ws.resellerWalletState(reseller, rt.now, true); !active {
				return nil, fmt.Errorf("reseller panel suspended")
			}
			in := resellerClientInput{
				NodeID: raw.NodeID, ProfilePlan: order.Profile,
				TrafficLimitGB: quota, MaxClients: raw.MaxClients,
			}
			if err := rt.ws.checkResellerClientCaps(reseller, in, raw, rt.now); err != nil {
				return nil, err
			}
			renewalCapAt = rt.ws.resellerClientExpiryCap(reseller, rt.now)
		}
		var currentExpiry int64
		if !before.ExpiresAt.IsZero() {
			currentExpiry = before.ExpiresAt.Unix()
		}
		targetExpiry := service.AddCalendarDuration(time.Unix(order.PreExpiry, 0), order.Months, order.Days).Unix()
		already := order.PreExpiry > 0 && currentExpiry >= targetExpiry-3600
		if order.PreExpiry == 0 {
			order.PreExpiry = currentExpiry
			if order.PreExpiry == 0 {
				order.PreExpiry = rt.now
			}
			rt.saveState()
		}
		// Preserve the operator's stored toggle: a renewal extends
		// time/quota, it does not lift a suspension (round 9).
		cycle, enabled, profile := order.TrafficReset, raw.Enabled, order.Profile
		policies := matcher.PlanPolicyKeys(profile)
		req := service.UpdateClientRequest{
			TrafficLimitGB: &quota, TrafficResetCycle: &cycle,
			Enabled: &enabled, ProfilePlan: &profile, CustomPolicies: &policies,
		}
		if order.Days == 0 && order.Months == 0 {
			zero := time.Time{}
			req.ExpiresAt = &zero
		} else if !already && currentExpiry > 0 {
			base := time.Unix(currentExpiry, 0)
			if rt.now > currentExpiry {
				base = time.Unix(rt.now, 0)
			}
			expiry := service.AddCalendarDuration(base, order.Months, order.Days)
			req.ExpiresAt = &expiry
		}
		// Round 54 clamped timed renewals to the panel
		// duration; round 62: the lifetime branch above (and
		// a legacy lifetime/over-cap client renewing a timed
		// plan, where ExpiresAt stays nil) bypassed the same
		// cap, so a reseller buyer outlived the panel
		// forever. Every renewal outcome clamps here.
		req.ExpiresAt = clampRenewalExpiry(req.ExpiresAt, currentExpiry, renewalCapAt)
		// Round 12: settle PAYG before the expiry moves, or the
		// expired/disabled gap before this renewal gets back-billed
		// under the new expiry. A failed settle blocks the renewal
		// (provisioning is retry-safe).
		if err := rt.ws.settleClientBilling(order.PanelClientID, rt.now); err != nil {
			return nil, err
		}
		// Round 80: persist the pre-traffic snapshot BEFORE the
		// update, so a crash/retry after it recomputes the same
		// absolute quota from the snapshot instead of adding the
		// plan volume to the already-raised limit again. Usage
		// itself is never reset: remaining volume carries over.
		if !order.PreTrafficSnapshot && !order.TrafficResetDone {
			fresh, err := rt.ws.clients.GetClient(order.PanelClientID)
			if err != nil {
				return nil, err
			}
			order.PreTrafficSnapshot = true
			order.PreTrafficLimitGB = fresh.TrafficLimitGB
			order.PreTrafficUsedBytes = fresh.TrafficUsedBytes
			if err := rt.saveState(); err != nil {
				return nil, err
			}
			quota = renewalQuotaGB(order.PreTrafficLimitGB, order.PreTrafficUsedBytes, order.QuotaGB)
		}
		client, err := rt.ws.clients.UpdateClient(order.PanelClientID, req)
		if err != nil {
			return nil, err
		}
		if !order.TrafficResetDone {
			order.TrafficResetDone = true
			rt.saveState()
		}
		if refreshed, err := rt.ws.clients.GetClient(order.PanelClientID); err == nil {
			client = refreshed
		}
		// Renewal of a reseller-owned client must bump gateway
		// configs (and billing tracking) even though ownership
		// does not change.
		if client.OwnerResellerID != "" {
			rt.ws.trackResellerUserBilling(client.ID, client.OwnerResellerID, rt.now)
		}
		// Every renewal bumps, master-owned included: the client may
		// sit on an external node, and without the bump that node
		// keeps serving the pre-renewal expiry/quota.
		rt.ws.bumpAllGatewayConfigs(rt.now)
		if rt.ws.clients != nil {
			rt.ws.clients.Reload()
		}
		return client, nil
	}
	marker := "tg-order:" + order.ID
	if clients, err := rt.ws.clients.ListClients(); err == nil {
		for i := range clients {
			if strings.Contains(clients[i].Note, marker) {
				return &clients[i], nil
			}
		}
	}
	// Reseller bot: re-check caps at provision time under the
	// per-reseller lock (round 7). The order-time check ran under
	// salesBotMu only, so a panel-side create in between could
	// take the last slot and this provision would exceed the cap.
	// Ownership is assigned inside the same section (the sweep
	// then finds it already owned) so the new client counts
	// against the cap immediately.
	if rt.ws.salesScope != "" && rt.ws.db != nil {
		unlock := lockResellerCaps(rt.ws.salesScope)
		defer unlock()
		reseller, err := rt.ws.db.GetReseller(rt.ws.salesScope)
		if err != nil || reseller == nil {
			return nil, fmt.Errorf("reseller unavailable")
		}
		in := resellerClientInput{ProfilePlan: order.Profile, TrafficLimitGB: order.QuotaGB, MaxClients: orderEffectiveMaxClients(order, true)}
		if nodes := rt.ws.allowedNodeIDsFor(reseller); len(nodes) > 0 {
			in.NodeID = nodes[0]
		}
		if err := rt.ws.checkResellerClientCaps(reseller, in, nil, rt.now); err != nil {
			return nil, err
		}
		client, err := rt.ws.clients.ProvisionClient(service.CreateClientRequest{
			Name: fmt.Sprintf("tg-%d", order.TelegramUserID),
			Days: order.Days, Months: order.Months,
			TrafficLimitGB:    order.QuotaGB,
			TrafficResetCycle: order.TrafficReset,
			Note:              fmt.Sprintf("%s tg:%d profile:%s plan:%s", marker, order.TelegramUserID, order.Profile, order.PlanID),
			CustomPolicies:    matcher.PlanPolicyKeys(order.Profile),
			ProfilePlan:       order.Profile,
			MaxClients:        orderEffectiveMaxClients(order, true),
		})
		if err != nil {
			return nil, err
		}
		// Round 9: any failure after provisioning compensates by
		// deleting the new client, exactly like the panel path.
		// The old silent fall-through delivered an ownerless
		// master client to a reseller buyer: uncapped, unbilled,
		// and invisible to the reseller.
		compensate := func(err error) (*database.Client, error) {
			_ = rt.ws.db.DeleteResellerUserBilling(client.ID)
			if derr := rt.ws.db.DeleteClient(client.ID); derr != nil {
				return nil, fmt.Errorf("%v (compensating delete also failed: %v)", err, derr)
			}
			if rt.ws.clients != nil {
				rt.ws.clients.Reload()
			}
			return nil, err
		}
		raw, err := rt.ws.db.GetClientRaw(client.ID)
		if err != nil || raw == nil {
			if err == nil {
				err = fmt.Errorf("client not found after provisioning")
			}
			return compensate(err)
		}
		raw.OwnerResellerID = reseller.ID
		if raw.NodeID == "" {
			raw.NodeID = in.NodeID
		}
		// Expiry cap, exactly like createResellerClient: the user
		// never outlives the panel's purchased duration.
		if capAt := rt.ws.resellerClientExpiryCap(reseller, rt.now); capAt > 0 {
			capTime := time.Unix(capAt, 0)
			if raw.ExpiresAt.IsZero() || raw.ExpiresAt.After(capTime) {
				raw.ExpiresAt = capTime
			}
		}
		if err := rt.ws.db.SaveClient(*raw); err != nil {
			return compensate(err)
		}
		client = raw
		if err := rt.ws.trackResellerUserBillingErr(client.ID, reseller.ID, rt.now); err != nil {
			return compensate(err)
		}
		return client, nil
	}
	return rt.ws.clients.ProvisionClient(service.CreateClientRequest{
		Name: fmt.Sprintf("tg-%d", order.TelegramUserID),
		Days: order.Days, Months: order.Months,
		TrafficLimitGB:    order.QuotaGB,
		TrafficResetCycle: order.TrafficReset,
		Note:              fmt.Sprintf("%s tg:%d profile:%s plan:%s", marker, order.TelegramUserID, order.Profile, order.PlanID),
		CustomPolicies:    matcher.PlanPolicyKeys(order.Profile),
		ProfilePlan:       order.Profile,
		MaxClients:        orderEffectiveMaxClients(order, false),
	})
}

// --- delivery ---------------------------------------------------------------------

// dnsLines lists the copyable DNS endpoints for a delivery card:
// plain DNS (public IP), DoH URL and DoT host:port when configured.
func (rt *salesBotRuntime) dnsLines(lang string, dnsClient *database.Client) []string {
	var out []string
	seen := map[string]bool{}
	add := func(label, value string) {
		// Dedupe per label. Secondary is a distinct address of
		// the same node or absent (round 22) — never a repeat.
		if value == "" || seen[label+"\x00"+value] {
			return
		}
		seen[label+"\x00"+value] = true
		out = append(out, label+":", "<code>"+sbEsc(value)+"</code>")
	}
	primary, _ := rt.ws.dnsPairForClient(dnsClient, rt.ws.settings.GetPublicIP())
	if primary != "" {
		add("Primary DNS", primary)
		// Single-DNS: no Secondary line ever; the note says
		// plainly that the second field stays empty.
		out = append(out, singleDNSNote(lang))
	}
	add("DoH", rt.ws.dohURLForClient(dnsClient))
	host := rt.ws.resellerSubDomain(dnsClient)
	if host == "" && rt.ws.tlsSettings != nil {
		host = strings.TrimSpace(rt.ws.tlsSettings.GetDoTDomain())
	}
	if host == "" {
		host = rt.ws.effectivePanelDomain()
	}
	if host != "" && net.ParseIP(host) == nil {
		add("DoT", fmt.Sprintf("%s:%d", host, dotPortForDisplay(rt.ws.dnsCfg)))
	}
	return out
}

// deliveryRegisterSecret is the secret a delivery/My-subscriptions
// card shows for this client, issuing one first for a secretless
// legacy record. "" only when there is no client or the issue
// failed (the card then omits the line rather than showing blank).
func (rt *salesBotRuntime) deliveryRegisterSecret(client *database.Client) string {
	if client == nil || rt.ws.ipRegisterNoPassword() {
		// No-password mode: no secret is shown, copied or
		// issued for delivery/mini-app surfaces.
		return ""
	}
	if client.RegisterSecret != "" {
		return client.RegisterSecret
	}
	if rt.ws.clients == nil {
		return ""
	}
	secret, err := rt.ws.clients.EnsureRegisterSecret(client.ID)
	if err != nil {
		return ""
	}
	client.RegisterSecret = secret
	return secret
}

// deliveryText is the modern subscription hand-over card: congrats,
// plan/duration/volume, expiry, copyable link and DNS, one short
// register-IP line. Nothing else.
func (rt *salesBotRuntime) deliveryText(lang, titleKey, profile string, months, days int, quotaGB float64, sub *salesBotSubscription, client *database.Client) (string, string) {
	lines := []string{
		sbTr(lang, titleKey), "",
		fmt.Sprintf("%s %s: <b>%s</b>", sbProfileIcon(profile), sbTr(lang, "plan"),
			sbEsc(sbProfileLabel(profile, lang))),
		fmt.Sprintf("⏳ %s: %s", sbTr(lang, "term"), sbDurationText(months, days, lang)),
		fmt.Sprintf("📊 %s: %s", sbTr(lang, "volume"), sbQuotaText(quotaGB, lang)),
	}
	var expiry int64
	if sub != nil {
		expiry = sub.ExpiresAt
	}
	if client != nil && !client.ExpiresAt.IsZero() {
		expiry = client.ExpiresAt.Unix()
	}
	if expiry > 0 {
		line := fmt.Sprintf("📅 %s: %s", sbTr(lang, "expiry"), sbFmtDate(expiry))
		if left := sbDaysLeft(rt.now, expiry); left > 0 {
			line += " · " + fmt.Sprintf(sbTr(lang, "days_left"), left)
		}
		lines = append(lines, line)
	}
	link := ""
	if client != nil {
		link = rt.ws.subscriptionLinkForClient(client)
	}
	if link != "" {
		lines = append(lines, "", "🔗 "+sbTr(lang, "link")+":", "<code>"+sbEsc(link)+"</code>")
	}
	// The registration secret rides the delivery card NEXT TO the
	// link: the portal asks for it before it will bind an IP, and a
	// card without it dead-ended every buyer at that prompt. A
	// secretless legacy record gets one issued here so the card
	// never shows an empty secret.
	if secret := rt.deliveryRegisterSecret(client); secret != "" {
		lines = append(lines, "", sbTr(lang, "register_secret")+":", "<code>"+sbEsc(secret)+"</code>")
	}
	if dns := rt.dnsLines(lang, client); len(dns) > 0 {
		lines = append(lines, "", "🌐 DNS")
		lines = append(lines, dns...)
	}
	lines = append(lines, "", rt.sbTrNoPassword(lang, "open_link_hint"))
	return strings.Join(lines, "\n"), link
}

func (rt *salesBotRuntime) deliveryKeyboard(lang, link string) map[string]any {
	rows := [][]map[string]any{}
	if link != "" && len([]rune(link)) <= 256 && shopBool(rt.shop().MiscGetLinkButton, true) {
		rows = append(rows, []map[string]any{kbCopyButton(sbTr(lang, "copy_link"), link)})
	}
	if link != "" {
		rows = append(rows, []map[string]any{kbURLButton(sbTr(lang, "guide"), link)})
	} else {
		rows = append(rows, []map[string]any{kbButton(sbTr(lang, "guide"), "guide")})
	}
	rows = append(rows, []map[string]any{
		kbButton(sbTr(lang, "menu_subs"), "menu:subs"),
		kbButton(sbTr(lang, "menu_support"), "menu:support"),
	})
	return inlineKeyboard(rows...)
}

func (rt *salesBotRuntime) sendDelivery(chatID int64, lang, titleKey, profile string, months, days int, quotaGB float64, sub *salesBotSubscription, client *database.Client) error {
	rt.markEffect("delivery_sub")
	text, link := rt.deliveryText(lang, titleKey, profile, months, days, quotaGB, sub, client)
	return rt.sendHTML(chatID, text, rt.deliveryKeyboard(lang, link))
}

// --- trial / link / support ---------------------------------------------------------------

func (rt *salesBotRuntime) finishTrial(chatID int64, lang string, tg *tgUser) {
	// Round 81: a stale trial button / mini-app claim must not
	// bypass pause_dns (showTrial already gates the screen).
	if rt.salesPaused(false) && !rt.isAdmin(tg.ID) {
		rt.showPaused(chatID, lang)
		return
	}
	// Round 17: re-check forced join at claim time, not only when
	// the trial screen opened. A known non-member gets the join
	// screen; an uncheckable membership never locks the buyer out
	// (joinGateBlocksOrder), matching the screen gate.
	if rt.joinGateBlocksOrder(tg.ID) {
		rt.joinGateOK(chatID, lang, tg.ID, "menu:trial")
		return
	}
	if !rt.cfg.TrialEnabled {
		rt.presentHTML(chatID, sbTr(lang, "trial_disabled"), inlineKeyboard(sbMainRow(lang)))
		return
	}
	username := strings.ToLower(tg.Username)
	for _, claim := range rt.state.TrialClaims {
		if claim.TelegramUserID == tg.ID {
			rt.presentHTML(chatID, sbTr(lang, "trial_used"), inlineKeyboard(
				[]map[string]any{kbButton(sbTr(lang, "menu_buy"), "menu:buy")},
				sbMainRow(lang),
			))
			return
		}
	}
	profile, days, quota := rt.trialTerms()
	if profile == "" {
		// Round 78: allowed plans cleared in this scope.
		rt.presentHTML(chatID, sbTr(lang, "trial_disabled"), inlineKeyboard(sbMainRow(lang)))
		return
	}
	if rt.ws.clients == nil {
		_ = rt.send(chatID, salesBotUnavailable, nil)
		return
	}
	// Round 14: the trial marker is scope-bound. The old shared
	// tg-trial:<id> marker let a reseller bot re-link (and the
	// sweep then transfer ownership of) a MASTER trial, and vice
	// versa. Master keeps its historical marker; a reseller scope
	// stamps tg-trial:<scope>:<id> and only ever matches clients
	// it already owns.
	scope := rt.ws.salesScope
	marker := fmt.Sprintf("tg-trial:%d", tg.ID)
	if scope != "" {
		marker = fmt.Sprintf("tg-trial:%s:%d", scope, tg.ID)
	}
	legacyMarker := fmt.Sprintf("tg-trial:%d", tg.ID)
	// Retry-safe: a trial already provisioned for this account (crash
	// before the claim was saved) is re-linked, never duplicated.
	var client *database.Client
	if clients, err := rt.ws.clients.ListClients(); err == nil {
		for i := range clients {
			if clients[i].OwnerResellerID != scope {
				continue
			}
			// Exact field match: a substring search for tg-trial:123
			// also matches tg-trial:1234 and would hand that user's
			// trial link to a different account. A legacy unscoped
			// marker counts only on a client this scope already owns.
			for _, field := range strings.Fields(clients[i].Note) {
				if field == marker || (scope != "" && field == legacyMarker) {
					client = &clients[i]
					break
				}
			}
			if client != nil {
				break
			}
		}
	}
	if client == nil && scope != "" {
		// Reseller trial = paid provision rules (round 14): under
		// the cap lock, fresh tenant, enabled + service-active
		// (suspension), allowed plan, allowed node, user/traffic
		// caps — all checked before anything is created, ownership
		// assigned inside the same section. The old path created
		// an ownerless master client and let the sweep adopt it,
		// bypassing every one of those gates. Buyer messages are
		// sent after the lock is released.
		failKind := ""
		func() {
			unlock := lockResellerCaps(scope)
			defer unlock()
			reseller, err := rt.ws.db.GetReseller(scope)
			if err != nil || reseller == nil || !reseller.Enabled {
				failKind = "disabled"
				return
			}
			in := resellerClientInput{ProfilePlan: profile, TrafficLimitGB: quota, MaxClients: 1}
			if nodes := rt.ws.allowedNodeIDsFor(reseller); len(nodes) > 0 {
				in.NodeID = nodes[0]
			}
			if err := rt.ws.checkResellerClientCaps(reseller, in, nil, rt.now); err != nil {
				failKind = "cap"
				return
			}
			created, err := rt.ws.clients.ProvisionClient(service.CreateClientRequest{
				Name:           fmt.Sprintf("trial tg-%d", tg.ID),
				Days:           days,
				TrafficLimitGB: quota,
				Note:           fmt.Sprintf("%s profile:%s", marker, profile),
				CustomPolicies: matcher.PlanPolicyKeys(profile),
				ProfilePlan:    profile,
			})
			if err != nil {
				failKind = "unavailable"
				return
			}
			compensate := func() {
				_ = rt.ws.db.DeleteResellerUserBilling(created.ID)
				_ = rt.ws.db.DeleteClient(created.ID)
				if rt.ws.clients != nil {
					rt.ws.clients.Reload()
				}
				failKind = "unavailable"
			}
			raw, err := rt.ws.db.GetClientRaw(created.ID)
			if err != nil || raw == nil {
				compensate()
				return
			}
			raw.OwnerResellerID = reseller.ID
			if raw.NodeID == "" {
				raw.NodeID = in.NodeID
			}
			// Expiry cap, exactly like createResellerClient.
			if capAt := rt.ws.resellerClientExpiryCap(reseller, rt.now); capAt > 0 {
				capTime := time.Unix(capAt, 0)
				if raw.ExpiresAt.IsZero() || raw.ExpiresAt.After(capTime) {
					raw.ExpiresAt = capTime
				}
			}
			if err := rt.ws.db.SaveClient(*raw); err != nil {
				compensate()
				return
			}
			if err := rt.ws.trackResellerUserBillingErr(raw.ID, reseller.ID, rt.now); err != nil {
				compensate()
				return
			}
			client = raw
		}()
		switch failKind {
		case "disabled":
			rt.presentHTML(chatID, sbTr(lang, "trial_disabled"), inlineKeyboard(sbMainRow(lang)))
			return
		case "cap":
			rt.presentHTML(chatID, shopText(lang,
				"در حال حاضر امکان صدور تست رایگان نیست؛ بعداً دوباره تلاش کنید.",
				"A free trial cannot be issued right now; please try again later."),
				inlineKeyboard(sbMainRow(lang)))
			return
		case "unavailable":
			_ = rt.send(chatID, salesBotUnavailable, nil)
			return
		}
	}
	if client == nil {
		created, err := rt.ws.clients.ProvisionClient(service.CreateClientRequest{
			Name:           fmt.Sprintf("trial tg-%d", tg.ID),
			Days:           days,
			TrafficLimitGB: quota,
			Note:           fmt.Sprintf("%s profile:%s", marker, profile),
			CustomPolicies: matcher.PlanPolicyKeys(profile),
			ProfilePlan:    profile,
		})
		if err != nil {
			_ = rt.send(chatID, salesBotUnavailable, nil)
			return
		}
		client = created
	}
	rt.state.TrialClaims[strconv.FormatInt(tg.ID, 10)] = &salesBotTrialClaim{
		TelegramUserID: tg.ID, Username: username,
		PanelClientID: client.ID, CreatedAt: rt.now,
	}
	var expiry int64
	if !client.ExpiresAt.IsZero() {
		expiry = client.ExpiresAt.Unix()
	}
	sub, exists := rt.state.Subscriptions[client.ID]
	if !exists {
		sub = &salesBotSubscription{PanelClientID: client.ID, CreatedAt: rt.now}
		rt.state.Subscriptions[client.ID] = sub
	}
	sub.TelegramUserID = tg.ID
	sub.Profile = profile
	sub.PlanID = "trial"
	sub.ExpiresAt = expiry
	sub.UpdatedAt = rt.now
	rt.saveState()
	_ = rt.sendDelivery(chatID, lang, "trial_ready", profile, 0, days, quota, sub, client)
}

func (rt *salesBotRuntime) finishLink(chatID int64, lang string, msg *tgMessage, text string) {
	if msg.MessageID != 0 {
		rt.deleteMessage(chatID, msg.MessageID)
	}
	parts := strings.Fields(text)
	bad := func() {
		rt.presentHTML(chatID, sbTr(lang, "link_bad"), inlineKeyboard(
			[]map[string]any{kbButton(sbTr(lang, "menu_link"), "menu:link")},
			sbMainRow(lang),
		))
	}
	key := strconv.FormatInt(msg.From.ID, 10)
	attempts := []int64{}
	for _, at := range rt.state.LinkAttempts[key] {
		if at > rt.now-3600 {
			attempts = append(attempts, at)
		}
	}
	if len(attempts) >= 5 {
		bad()
		return
	}
	rt.state.LinkAttempts[key] = append(attempts, rt.now)
	rt.saveState()
	if len(parts) < 2 || rt.ws.clients == nil {
		bad()
		return
	}
	client, err := rt.ws.clients.GetClient(parts[0])
	if err != nil || client.Token == "" ||
		subtle.ConstantTimeCompare([]byte(client.Token), []byte(parts[1])) != 1 {
		bad()
		return
	}
	profile := sbGamingProfile(client.ProfilePlan)
	var expiry int64
	if !client.ExpiresAt.IsZero() {
		expiry = client.ExpiresAt.Unix()
	}
	sub, exists := rt.state.Subscriptions[client.ID]
	if exists && sub.TelegramUserID != msg.From.ID {
		rt.presentHTML(chatID, sbTr(lang, "link_owned"), inlineKeyboard(sbMainRow(lang)))
		return
	}
	if !exists {
		sub = &salesBotSubscription{PanelClientID: client.ID, CreatedAt: rt.now, PlanID: "linked"}
		rt.state.Subscriptions[client.ID] = sub
	}
	sub.TelegramUserID = msg.From.ID
	sub.Profile = profile
	sub.ExpiresAt = expiry
	sub.UpdatedAt = rt.now
	rt.saveState()
	rt.presentHTML(chatID, sbTr(lang, "link_ok"), inlineKeyboard(
		[]map[string]any{kbButton(sbTr(lang, "menu_subs"), "menu:subs")},
		sbMainRow(lang),
	))
}

func (rt *salesBotRuntime) createRequest(kind string, tg *tgUser, text string) *salesBotRequest {
	rt.state.NextRequestID++
	req := &salesBotRequest{
		ID: rt.state.NextRequestID, Kind: kind, TelegramUserID: tg.ID,
		Username: tg.Username, Text: text, Status: "pending",
		CreatedAt: rt.now, UpdatedAt: rt.now,
	}
	rt.state.Requests[strconv.FormatInt(req.ID, 10)] = req
	return req
}

func (rt *salesBotRuntime) notifyAdminRequest(req *salesBotRequest) {
	who := sbEsc(rt.admUserLabel(req.Username, "fa"))
	text := fmt.Sprintf("📩 <b>درخواست پشتیبانی</b>\n👤 کاربر: %s\n💬 %s",
		who, sbEsc(sbTruncateRunes(req.Text, 1000)))
	rows := [][]map[string]any{
		{kbButton("✏️ پاسخ دادن", "adm:reply:"+strconv.FormatInt(req.ID, 10))},
		{kbButton("🆘 پشتیبانی", "adm:support"), kbButton("👑 مدیریت", "adm:home")},
	}
	for _, target := range rt.alertTargets() {
		var kb any
		if rt.isAdmin(target) {
			kb = inlineKeyboard(rows...)
		}
		_ = rt.sendHTML(target, text, kb)
		if req.FileID != "" {
			_ = rt.sendMedia(target, req.FileKind, req.FileID, "📎 پیوست درخواست پشتیبانی")
		}
	}
}

// --- alert contact registration -------------------------------------------------------------

func (rt *salesBotRuntime) isContactUser(tg *tgUser) bool {
	if tg.Username == "" {
		return false
	}
	return strings.EqualFold("@"+strings.TrimPrefix(tg.Username, "@"), rt.contactUsername())
}

// registerManagerChat stores a confirmed chat as the one Telegram
// manager: order approvals, alerts, renewal copies and backup all
// default to it (advanced overrides are left untouched).
func (rt *salesBotRuntime) registerManagerChat(chatID int64, username string) bool {
	if chatID == 0 {
		return false
	}
	prevID, prevUsername := rt.bot.AdminID, rt.bot.ManagerUsername
	rt.bot.AdminID = strconv.FormatInt(chatID, 10)
	if username != "" {
		rt.bot.ManagerUsername = "@" + strings.TrimPrefix(username, "@")
	}
	if err := rt.saveBot(); err != nil {
		rt.bot.AdminID, rt.bot.ManagerUsername = prevID, prevUsername
		return false
	}
	return true
}

// registerAlertChat is the legacy name used by admin screens: it now
// registers the manager, not a separate alert recipient.
func (rt *salesBotRuntime) registerAlertChat(chatID int64) bool {
	return rt.registerManagerChat(chatID, "")
}

func (rt *salesBotRuntime) makeConnectCode() string {
	code := sbRandomHex(9)
	sum := sha256.Sum256([]byte(code))
	rt.state.ConnectHash = hex.EncodeToString(sum[:])
	rt.state.ConnectExpires = rt.now + 3600
	rt.saveState()
	return code
}

func (rt *salesBotRuntime) handleConnectAdmin(chatID int64, tg *tgUser, text, lang string) {
	fields := strings.Fields(text)
	code := ""
	if len(fields) > 1 {
		code = fields[1]
	}
	ok := false
	if code != "" {
		// The one-time panel code is the proof: whoever the operator
		// hands it to becomes the manager, no numeric id typed.
		sum := sha256.Sum256([]byte(code))
		if rt.state.ConnectHash != "" && rt.now <= rt.state.ConnectExpires &&
			subtle.ConstantTimeCompare([]byte(hex.EncodeToString(sum[:])), []byte(rt.state.ConnectHash)) == 1 {
			ok = rt.registerManagerChat(chatID, tg.Username)
			if ok {
				rt.state.ConnectHash = ""
				rt.state.ConnectExpires = 0
				rt.saveState()
			}
		}
	} else if rt.isContactUser(tg) || rt.isAdmin(tg.ID) {
		ok = rt.registerManagerChat(chatID, tg.Username)
	}
	if ok {
		msg := "✅ Telegram manager connected; order approvals, alerts, renewal reminders and backups will come to this chat."
		if lang == "fa" {
			msg = "✅ مدیر تلگرام وصل شد؛ از این به بعد تأیید سفارش‌ها، هشدارها، یادآوری تمدید و بکاپ به همین چت می‌رسد."
		}
		_ = rt.send(chatID, rt.withContact(msg, lang), nil)
		return
	}
	msg := "⛔ Not connected. Tap Connect manager in the panel and send the one-time code here, or start the bot from the contact account."
	if lang == "fa" {
		msg = "⛔ وصل نشد. در پنل «اتصال مدیر» را بزنید و کد یک‌بارمصرف را همین‌جا بفرستید، یا با حساب تماس ربات را استارت کنید."
	}
	_ = rt.send(chatID, rt.withContact(msg, lang), nil)
}

// --- admin -----------------------------------------------------------------------------------
//
// Button-first management: a short status/stats card, glass-button
// sections with card lists, and step-by-step flows for broadcast,
// backup, block/unblock, reply and settings. No numeric chat ids and
// no command list are ever shown; the slash commands stay as hidden
// shortcuts into the same screens.

func admText(lang, fa, en string) string {
	if lang == "fa" {
		return fa
	}
	return en
}

func sbNormalizeDigits(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= '۰' && r <= '۹':
			return '0' + (r - '۰')
		case r >= '٠' && r <= '٩':
			return '0' + (r - '٠')
		}
		return r
	}, s)
}

// sbParseAmount reads a typed amount ("۳۰۰٬۰۰۰ تومان", "300,000",
// "۵۰٫۵" = 50.5 -> 51). Persian/Arabic digits and thousand
// separators are normalised; a decimal part (٫ or .) rounds to the
// nearest Toman instead of being concatenated ("1.5" used to read
// as 15).
func sbParseAmount(s string) (int64, bool) {
	norm := sbNormalizeDigits(s)
	var intDigits, fracDigits []byte
	seenDot := false
	for _, r := range norm {
		switch {
		case r >= '0' && r <= '9':
			if seenDot {
				fracDigits = append(fracDigits, byte(r))
			} else {
				intDigits = append(intDigits, byte(r))
			}
		case r == '.' || r == '٫':
			if seenDot {
				return 0, false
			}
			seenDot = true
		case r == ',' || r == '٬' || r == ' ' || r == '\u00a0':
			// thousand separators / spaces
		case r == '-':
			return 0, false
		}
	}
	if len(intDigits) == 0 || len(intDigits) > 15 {
		return 0, false
	}
	amount, err := strconv.ParseInt(string(intDigits), 10, 64)
	if err != nil || amount < 0 || amount > 1000000000000 {
		return 0, false
	}
	if len(fracDigits) > 0 && fracDigits[0] >= '5' {
		amount++
	}
	if amount <= 0 {
		return 0, false
	}
	return amount, true
}

func sbGroupedCard(card string) string {
	var digits []byte
	for _, r := range sbNormalizeDigits(card) {
		if r >= '0' && r <= '9' {
			digits = append(digits, byte(r))
		}
	}
	if len(digits) < 16 {
		return strings.TrimSpace(card)
	}
	var parts []string
	for i := 0; i < len(digits); i += 4 {
		end := i + 4
		if end > len(digits) {
			end = len(digits)
		}
		parts = append(parts, string(digits[i:end]))
	}
	return strings.Join(parts, "-")
}

func (rt *salesBotRuntime) admBackRow(lang, back string) []map[string]any {
	return []map[string]any{
		kbButton(admText(lang, "⬅️ برگشت", "⬅️ Back"), back),
		kbButton(sbTr(lang, "main_menu"), "menu:main"),
	}
}

func (rt *salesBotRuntime) admUserLabel(username, lang string) string {
	username = strings.TrimPrefix(strings.TrimSpace(username), "@")
	if username != "" {
		return "@" + username
	}
	return admText(lang, "کاربر تلگرام", "Telegram user")
}

// admAlertState is the human alert-recipient state; never the numeric
// id itself.
func (rt *salesBotRuntime) admAlertState(lang string) string {
	if rt.managerChatID() != 0 {
		return admText(lang, "مدیر تلگرام وصل است ✅",
			"Telegram manager connected ✅")
	}
	return admText(lang, "مدیر تلگرام هنوز وصل نیست",
		"Telegram manager not connected yet")
}

type admCounts struct {
	pendingOrders, pendingRequests, pendingSupport int
	subs, users, expiring                          int
}

func (rt *salesBotRuntime) admCounts() admCounts {
	var c admCounts
	for _, o := range rt.state.Orders {
		if o.Status == "pending" || o.Status == "provisioning" || o.Status == "awaiting_payment" {
			c.pendingOrders++
		}
	}
	for _, r := range rt.state.Requests {
		if r.Status == "pending" {
			c.pendingRequests++
			if r.Kind == "support" {
				c.pendingSupport++
			}
		}
	}
	c.subs = len(rt.state.Subscriptions)
	for _, u := range rt.state.Users {
		if u.RulesAcceptedAt > 0 {
			c.users++
		}
	}
	for _, sub := range rt.state.Subscriptions {
		if sub.ExpiresAt > rt.now && sub.ExpiresAt <= rt.now+7*86400 {
			c.expiring++
		}
	}
	return c
}

func (rt *salesBotRuntime) showAdmin(chatID int64, lang string, userID int64) {
	if !rt.isAdmin(userID) {
		_ = rt.send(chatID, sbTr(lang, "admin_only"), nil)
		return
	}
	if u, ok := rt.state.Users[strconv.FormatInt(userID, 10)]; ok {
		u.clearSession()
	}
	c := rt.admCounts()
	status := admText(lang, "🔴 ربات غیرفعال است", "🔴 Bot is off")
	if rt.bot.Enabled && rt.bot.WebhookConnected {
		status = admText(lang, "🟢 ربات فعال و وصل است",
			"🟢 Bot is on and connected")
	} else if rt.bot.Enabled {
		status = admText(lang, "🟡 ربات فعال است", "🟡 Bot is on")
	}
	lines := []string{
		admText(lang, "👑 <b>مدیریت فروشگاه</b>", "👑 <b>Shop admin</b>"),
		status + " · 🔔 " + sbEsc(rt.admAlertState(lang)),
		"",
		admText(lang,
			fmt.Sprintf("🧾 سفارش در انتظار: <b>%d</b>   📨 درخواست باز: <b>%d</b>",
				c.pendingOrders, c.pendingRequests),
			fmt.Sprintf("🧾 Pending orders: <b>%d</b>   📨 Open requests: <b>%d</b>",
				c.pendingOrders, c.pendingRequests)),
		admText(lang,
			fmt.Sprintf("📦 اشتراک: <b>%d</b>   👥 کاربر: <b>%d</b>", c.subs, c.users),
			fmt.Sprintf("📦 Subscriptions: <b>%d</b>   👥 Users: <b>%d</b>", c.subs, c.users)),
		admText(lang,
			fmt.Sprintf("🆘 پشتیبانی باز: <b>%d</b>   ⏰ نزدیک انقضا: <b>%d</b>",
				c.pendingSupport, c.expiring),
			fmt.Sprintf("🆘 Open support: <b>%d</b>   ⏰ Expiring soon: <b>%d</b>",
				c.pendingSupport, c.expiring)),
		"",
		admText(lang, "یک بخش را انتخاب کنید:", "Pick a section:"),
	}
	if rt.shop().MiscShowErrors && len(rt.state.RecentErrors) > 0 {
		lines = append(lines, "", admText(lang, "⚠️ <b>خطاهای اخیر:</b>", "⚠️ <b>Recent errors:</b>"))
		for _, e := range rt.state.RecentErrors {
			lines = append(lines, "• "+sbEsc(e))
		}
	}
	backupRow := []map[string]any{
		kbButton(admText(lang, "⚙️ تنظیمات", "⚙️ Settings"), "adm:settings"),
	}
	if rt.ws.salesScope == "" {
		backupRow = []map[string]any{
			kbButton(admText(lang, "💾 بکاپ", "💾 Backup"), "adm:backup"),
			kbButton(admText(lang, "⚙️ تنظیمات", "⚙️ Settings"), "adm:settings"),
		}
	}
	rt.presentHTML(chatID, strings.Join(lines, "\n"), inlineKeyboard(
		[]map[string]any{
			kbButton(admText(lang,
				fmt.Sprintf("🧾 سفارش‌های در انتظار (%d)", c.pendingOrders),
				fmt.Sprintf("🧾 Pending orders (%d)", c.pendingOrders)), "adm:pending"),
			kbButton(admText(lang,
				fmt.Sprintf("📨 درخواست‌ها (%d)", c.pendingRequests),
				fmt.Sprintf("📨 Requests (%d)", c.pendingRequests)), "adm:requests"),
		},
		[]map[string]any{
			kbButton(admText(lang, "📦 اشتراک‌ها", "📦 Subscriptions"), "adm:subs"),
			kbButton(admText(lang, "👥 کاربران", "👥 Users"), "adm:users"),
		},
		[]map[string]any{
			kbButton(admText(lang,
				fmt.Sprintf("🆘 پشتیبانی (%d)", c.pendingSupport),
				fmt.Sprintf("🆘 Support (%d)", c.pendingSupport)), "adm:support"),
			kbButton(admText(lang, "📣 پیام همگانی", "📣 Broadcast"), "adm:broadcast"),
		},
		[]map[string]any{
			kbButton(admText(lang, "👛 فروشگاه و پرداخت", "👛 Shop & payments"), "adm:shop"),
			kbButton(admText(lang,
				fmt.Sprintf("🎫 تیکت‌ها (%d)", rt.openTicketCount()),
				fmt.Sprintf("🎫 Tickets (%d)", rt.openTicketCount())), "adm:tickets"),
		},
		backupRow,
		sbMainRow(lang),
	))
}

// --- admin sections (card lists + actions) ---------------------------------------------------

func (rt *salesBotRuntime) admShowPending(chatID int64, lang string) {
	var pending []*salesBotOrder
	for _, o := range rt.state.Orders {
		if o.Status == "pending" || o.Status == "provisioning" || o.Status == "awaiting_payment" {
			pending = append(pending, o)
		}
	}
	sort.Slice(pending, func(i, j int) bool { return pending[i].CreatedAt < pending[j].CreatedAt })
	title := admText(lang, "🧾 <b>سفارش‌های در انتظار</b>", "🧾 <b>Pending orders</b>")
	if len(pending) == 0 {
		rt.presentHTML(chatID, title+"\n\n"+admText(lang,
			"سفارش در انتظاری نیست. 🎉", "No pending orders. 🎉"),
			inlineKeyboard(rt.admBackRow(lang, "adm:home")))
		return
	}
	shown := pending
	if len(shown) > 6 {
		shown = shown[:6]
	}
	var cards []string
	rows := [][]map[string]any{}
	for i, o := range shown {
		kind := ""
		if o.Kind == "renewal" {
			kind = admText(lang, " (تمدید)", " (renewal)")
		}
		if o.Kind == "topup" {
			kind = admText(lang, " (شارژ کیف پول)", " (wallet top-up)")
		}
		if o.Kind == "panel" {
			kind = admText(lang, " (خرید پنل)", " (panel purchase)")
		}
		if o.Kind == "panel_wallet" {
			kind = admText(lang, " (شارژ پنل)", " (panel charge)")
		}
		card := fmt.Sprintf("%d) %s <b>%s</b>%s · %s\n   %s: <code>%s</code>\n   👤 %s · ⏳ %s · 📊 %s",
			i+1, sbProfileIcon(o.Profile), sbEsc(sbProfileLabel(o.Profile, lang)),
			kind, sbFormatPrice(o.Price, lang),
			sbTr(lang, "order_code"), sbOrderCode(o.ID),
			sbEsc(rt.admUserLabel(o.Username, lang)),
			sbDurationText(o.Months, o.Days, lang), sbQuotaText(o.QuotaGB, lang))
		if o.PayMethod != "" {
			card += "\n   💳 " + admText(lang, payMethodLabelFA(o.PayMethod), o.PayMethod)
		}
		for _, line := range orderSplitAdminLines(o) {
			card += "\n   " + line
		}
		if o.ReceiptText != "" {
			card += "\n   🧾 " + sbEsc(sbTruncateRunes(o.ReceiptText, 160))
		} else if o.ReceiptFileID != "" {
			card += "\n   🧾 " + admText(lang, "رسید عکس/فایل پیوست است",
				"Receipt photo/file attached")
		}
		cards = append(cards, card)
		rows = append(rows, []map[string]any{
			kbButton(admText(lang, fmt.Sprintf("✅ تأیید %d", i+1),
				fmt.Sprintf("✅ Approve %d", i+1)), "order:approve:"+o.ID),
			kbButton(admText(lang, fmt.Sprintf("🧾 رسید %d", i+1),
				fmt.Sprintf("🧾 Receipt %d", i+1)), "order:receipt:"+o.ID),
			kbButton(admText(lang, fmt.Sprintf("❌ رد %d", i+1),
				fmt.Sprintf("❌ Reject %d", i+1)), "order:reject:"+o.ID),
		})
	}
	text := title + "\n\n" + strings.Join(cards, "\n\n")
	if len(pending) > len(shown) {
		text += "\n\n" + admText(lang,
			"… و سفارش‌های بیشتر؛ بعد از بررسی این‌ها دوباره این بخش را باز کنید.",
			"… and more; reopen this section after handling these.")
	}
	rows = append(rows, rt.admBackRow(lang, "adm:home"))
	rt.presentHTML(chatID, text, inlineKeyboard(rows...))
}

func (rt *salesBotRuntime) admShowRequests(chatID int64, lang string, supportOnly bool) {
	var reqs []*salesBotRequest
	for _, r := range rt.state.Requests {
		if r.Status == "pending" && (!supportOnly || r.Kind == "support") {
			reqs = append(reqs, r)
		}
	}
	sort.Slice(reqs, func(i, j int) bool { return reqs[i].CreatedAt < reqs[j].CreatedAt })
	title := admText(lang, "📨 <b>درخواست‌ها</b>", "📨 <b>Requests</b>")
	if supportOnly {
		title = admText(lang, "🆘 <b>پشتیبانی</b>", "🆘 <b>Support</b>")
	}
	if len(reqs) == 0 {
		rt.presentHTML(chatID, title+"\n\n"+admText(lang,
			"درخواست بازی نیست. 🎉", "Nothing open. 🎉"),
			inlineKeyboard(rt.admBackRow(lang, "adm:home")))
		return
	}
	shown := reqs
	if len(shown) > 8 {
		shown = shown[:8]
	}
	var cards []string
	rows := [][]map[string]any{}
	for i, r := range shown {
		card := fmt.Sprintf("%d) 🆘 %s · 👤 %s", i+1,
			admText(lang, "پشتیبانی", "Support"),
			sbEsc(rt.admUserLabel(r.Username, lang)))
		if strings.TrimSpace(r.Text) != "" {
			card += "\n   💬 " + sbEsc(sbTruncateRunes(r.Text, 220))
		}
		cards = append(cards, card)
		rows = append(rows, []map[string]any{
			kbButton(admText(lang, fmt.Sprintf("✏️ پاسخ به %d", i+1),
				fmt.Sprintf("✏️ Reply to %d", i+1)),
				"adm:reply:"+strconv.FormatInt(r.ID, 10)),
		})
	}
	text := title + "\n\n" + strings.Join(cards, "\n\n")
	if len(reqs) > len(shown) {
		text += "\n\n" + admText(lang, "… و درخواست‌های بیشتر.", "… and more requests.")
	}
	rows = append(rows, rt.admBackRow(lang, "adm:home"))
	rt.presentHTML(chatID, text, inlineKeyboard(rows...))
}

func (rt *salesBotRuntime) admShowSubs(chatID int64, lang string) {
	var subs []*salesBotSubscription
	for _, s := range rt.state.Subscriptions {
		subs = append(subs, s)
	}
	sort.Slice(subs, func(i, j int) bool {
		ei, ej := subs[i].ExpiresAt, subs[j].ExpiresAt
		if ei == 0 {
			ei = 1 << 62
		}
		if ej == 0 {
			ej = 1 << 62
		}
		return ei < ej
	})
	title := admText(lang, "📦 <b>اشتراک‌ها</b>", "📦 <b>Subscriptions</b>")
	var text string
	if len(subs) == 0 {
		text = title + "\n\n" + admText(lang, "اشتراکی نیست.", "No subscriptions yet.")
	} else {
		shown := subs
		if len(shown) > 8 {
			shown = shown[:8]
		}
		var cards []string
		for i, sub := range shown {
			owner := ""
			if u, ok := rt.state.Users[strconv.FormatInt(sub.TelegramUserID, 10)]; ok {
				owner = rt.admUserLabel(u.Username, lang)
			} else {
				owner = rt.admUserLabel("", lang)
			}
			state := admText(lang, "🟢 فعال", "🟢 Active")
			if sub.ExpiresAt > 0 && sub.ExpiresAt <= rt.now {
				state = admText(lang, "🔴 منقضی", "🔴 Expired")
			} else if sub.ExpiresAt > 0 && sub.ExpiresAt <= rt.now+7*86400 {
				state = admText(lang, "🟠 نزدیک انقضا", "🟠 Expiring soon")
			}
			card := fmt.Sprintf("%d) %s <b>%s</b> · %s\n   👤 %s",
				i+1, sbProfileIcon(sub.Profile),
				sbEsc(sbProfileLabel(sub.Profile, lang)), state, sbEsc(owner))
			if sub.ExpiresAt > 0 {
				card += " · 📅 " + sbFmtDate(sub.ExpiresAt)
				if left := sbDaysLeft(rt.now, sub.ExpiresAt); left > 0 {
					card += " · " + fmt.Sprintf(sbTr(lang, "days_left"), left)
				}
			}
			cards = append(cards, card)
		}
		text = title + "\n\n" + strings.Join(cards, "\n\n")
		if len(subs) > len(shown) {
			text += "\n\n" + admText(lang,
				"… و اشتراک‌های بیشتر (نزدیک‌ترین انقضا اول).",
				"… and more subscriptions (soonest expiry first).")
		}
	}
	rt.presentHTML(chatID, text, inlineKeyboard(
		[]map[string]any{kbButton(admText(lang, "📨 ارسال یادآوری‌ها",
			"📨 Send reminders"), "adm:reminders")},
		rt.admBackRow(lang, "adm:home"),
	))
}

func (rt *salesBotRuntime) admShowUsers(chatID int64, lang string) {
	var users []*salesBotUser
	for _, u := range rt.state.Users {
		users = append(users, u)
	}
	sort.Slice(users, func(i, j int) bool { return users[i].UpdatedAt > users[j].UpdatedAt })
	title := admText(lang, "👥 <b>کاربران</b>", "👥 <b>Users</b>")
	if len(users) == 0 {
		rt.presentHTML(chatID, title+"\n\n"+admText(lang, "کاربری نیست.", "No users yet."),
			inlineKeyboard(rt.admBackRow(lang, "adm:home")))
		return
	}
	shown := users
	if len(shown) > 8 {
		shown = shown[:8]
	}
	var cards []string
	rows := [][]map[string]any{}
	for i, u := range shown {
		subCount, ordCount := 0, 0
		for _, s := range rt.state.Subscriptions {
			if s.TelegramUserID == u.ID {
				subCount++
			}
		}
		for _, o := range rt.state.Orders {
			if o.TelegramUserID == u.ID {
				ordCount++
			}
		}
		blocked := rt.isBlocked(u.ID)
		state := admText(lang, "🟢 فعال", "🟢 Active")
		if blocked {
			state = admText(lang, "⛔ مسدود", "⛔ Blocked")
		}
		if rt.isAdmin(u.ID) {
			state = admText(lang, "👑 مدیر", "👑 Admin")
		}
		cards = append(cards, fmt.Sprintf("%d) 👤 <b>%s</b> · %s\n   📦 %d · 🧾 %d",
			i+1, sbEsc(rt.admUserLabel(u.Username, lang)), state, subCount, ordCount))
		if rt.isAdmin(u.ID) {
			continue
		}
		if blocked {
			rows = append(rows, []map[string]any{kbButton(
				admText(lang, fmt.Sprintf("✅ رفع مسدودی %d", i+1),
					fmt.Sprintf("✅ Unblock %d", i+1)),
				"adm:unblock:"+strconv.FormatInt(u.ID, 10))})
		} else {
			rows = append(rows, []map[string]any{kbButton(
				admText(lang, fmt.Sprintf("⛔ مسدود کردن %d", i+1),
					fmt.Sprintf("⛔ Block %d", i+1)),
				"adm:block:"+strconv.FormatInt(u.ID, 10))})
		}
	}
	text := title + "\n\n" + strings.Join(cards, "\n\n")
	if len(users) > len(shown) {
		text += "\n\n" + admText(lang, "… و کاربران بیشتر (تازه‌ترین‌ها اول).",
			"… and more users (newest first).")
	}
	rows = append(rows, rt.admBackRow(lang, "adm:home"))
	rt.presentHTML(chatID, text, inlineKeyboard(rows...))
}

// --- step-by-step admin flows -----------------------------------------------------------------

func (rt *salesBotRuntime) admStartInput(chatID int64, lang string, u *salesBotUser,
	kind, target, title, guide, back string) {
	u.SessionState = "adm_input"
	u.Session = salesBotSession{
		AdminKind: kind, AdminTarget: target,
		AdminMsgID: rt.editMsgID, AdminBack: back,
	}
	rt.touchSession(u)
	rt.saveState()
	rt.presentHTML(chatID, "<b>"+sbEsc(title)+"</b>\n\n"+sbEsc(guide),
		inlineKeyboard([]map[string]any{
			kbButton(admText(lang, "⬅️ برگشت", "⬅️ Back"), back),
			kbButton(admText(lang, "✖️ لغو", "✖️ Cancel"), "adm:home"),
		}))
}

func (rt *salesBotRuntime) admResult(chatID int64, lang, text, back string) {
	rt.presentHTML(chatID, text, inlineKeyboard(rt.admBackRow(lang, back)))
}

func (rt *salesBotRuntime) admBroadcastRecipients() []*salesBotUser {
	var out []*salesBotUser
	seen := map[int64]bool{}
	for _, u := range rt.state.Users {
		if u == nil || u.ID == 0 || seen[u.ID] {
			continue
		}
		seen[u.ID] = true
		if rt.rulesAccepted(u) && !rt.isBlocked(u.ID) {
			out = append(out, u)
		}
	}
	return out
}

func (rt *salesBotRuntime) admShowBroadcast(chatID int64, lang string, u *salesBotUser) {
	count := len(rt.admBroadcastRecipients())
	rt.admStartInput(chatID, lang, u, "broadcast", "",
		admText(lang, "📣 پیام همگانی", "📣 Broadcast"),
		admText(lang,
			fmt.Sprintf("متن پیام را در یک پیام بفرستید.\nگیرنده: %d کاربر (قوانین را قبول کرده‌اند).\nقبل از ارسال، پیش‌نمایش می‌بینید و تأیید می‌گیرید؛ چیزی خودکار ارسال نمی‌شود.", count),
			fmt.Sprintf("Send the message text in one message.\nRecipients: %d users who accepted the rules.\nYou will preview and confirm before anything is sent.", count)),
		"adm:home")
}

func (rt *salesBotRuntime) admBroadcastPreview(chatID int64, lang, body string) {
	count := len(rt.admBroadcastRecipients())
	text := strings.Join([]string{
		admText(lang, "📣 <b>پیش‌نمایش پیام همگانی</b>", "📣 <b>Broadcast preview</b>"),
		admText(lang, fmt.Sprintf("گیرنده: <b>%d کاربر</b>", count),
			fmt.Sprintf("Recipients: <b>%d users</b>", count)),
		"", sbEsc(body), "",
		admText(lang, "ارسال شود؟", "Send it?"),
	}, "\n")
	rt.presentHTML(chatID, text, inlineKeyboard(
		[]map[string]any{kbButton(admText(lang, "📣 بله، ارسال به همه",
			"📣 Yes, send to all"), "adm:broadcast:send")},
		[]map[string]any{
			kbButton(admText(lang, "✏️ نوشتن دوباره", "✏️ Rewrite"), "adm:broadcast"),
			kbButton(admText(lang, "✖️ لغو", "✖️ Cancel"), "adm:home"),
		},
	))
}

func (rt *salesBotRuntime) admShowBackup(chatID int64, lang string) {
	text := strings.Join([]string{
		admText(lang, "💾 <b>بکاپ رمزگذاری‌شده</b>", "💾 <b>Encrypted backup</b>"),
		"",
		admText(lang,
			"یک نسخهٔ رمزگذاری‌شده از داده‌های پنل ساخته و با ربات بکاپ برای گیرندهٔ بکاپ ارسال می‌شود.",
			"An encrypted copy of the panel data is built and sent via the backup bot to the backup recipient."),
		"",
		admText(lang, "الان گرفته شود؟", "Take it now?"),
	}, "\n")
	rt.presentHTML(chatID, text, inlineKeyboard(
		[]map[string]any{kbButton(admText(lang, "💾 بله، گرفتن بکاپ",
			"💾 Yes, take backup"), "adm:backup:go")},
		rt.admBackRow(lang, "adm:home"),
	))
}

func (rt *salesBotRuntime) admShowSettings(chatID int64, lang, note string) {
	card := sbGroupedCard(rt.cfg.CardNumber)
	holder := strings.TrimSpace(rt.cfg.CardHolder)
	lines := []string{admText(lang, "⚙️ <b>تنظیمات</b>", "⚙️ <b>Settings</b>")}
	if note != "" {
		lines = append(lines, "", sbEsc(note))
	}
	status := admText(lang, "🔴 وضعیت ربات: <b>غیرفعال</b>", "🔴 Bot status: <b>off</b>")
	if rt.bot.Enabled && rt.bot.WebhookConnected {
		status = admText(lang, "🟢 وضعیت ربات: <b>فعال و وصل</b>",
			"🟢 Bot status: <b>on and connected</b>")
	} else if rt.bot.Enabled {
		status = admText(lang, "🟡 وضعیت ربات: <b>فعال</b>", "🟡 Bot status: <b>on</b>")
	}
	lines = append(lines, "", status, "",
		admText(lang, "💳 <b>کارت‌به‌کارت</b>", "💳 <b>Card-to-card</b>"))
	if card != "" {
		lines = append(lines, "<code>"+sbEsc(card)+"</code>")
		if holder != "" {
			lines = append(lines, admText(lang, "به نام: <b>"+sbEsc(holder)+"</b>",
				"Holder: <b>"+sbEsc(holder)+"</b>"))
		}
	} else {
		lines = append(lines, admText(lang, "شماره کارت تنظیم نشده ⚠️",
			"No card number set ⚠️"))
	}
	lines = append(lines, "", admText(lang, "💰 <b>قیمت پلن‌ها</b>", "💰 <b>Plan prices</b>"))
	rows := [][]map[string]any{
		{kbButton(admText(lang, "✏️ ویرایش کارت", "✏️ Edit card"), "adm:edit:card")},
	}
	plans := rt.enabledPlans()
	if len(plans) == 0 {
		lines = append(lines, admText(lang, "پلن فعالی برای فروش نیست.",
			"No plan is on sale."))
	}
	for _, plan := range plans {
		label := sbPlanLabel(plan, lang)
		lines = append(lines, fmt.Sprintf("%s %s: <b>%s</b> · %s · %s",
			sbProfileIcon(plan.ProfilePlan), sbEsc(label),
			sbFormatPrice(plan.Price, lang), sbDurationText(plan.Months, plan.Days, lang),
			sbQuotaText(plan.TrafficGB, lang)))
		rows = append(rows, []map[string]any{kbButton(
			admText(lang, "✏️ قیمت "+label, "✏️ "+label+" price"),
			"adm:edit:price:"+plan.ID)})
	}
	lines = append(lines, "",
		admText(lang, "🆘 تماس پشتیبانی: <b>"+sbEsc(rt.contactUsername())+"</b>",
			"🆘 Support contact: <b>"+sbEsc(rt.contactUsername())+"</b>"),
		"🔔 "+sbEsc(rt.admAlertState(lang)),
		admText(lang,
			"مدیر تلگرام با دکمهٔ اتصال پنل و کد یک‌بارمصرف وصل می‌شود؛ تأیید سفارش، هشدار، یادآوری و بکاپ پیش‌فرض به همان حساب می‌رود.",
			"Connect the Telegram manager from the panel with a one-time code; approvals, alerts, reminders and backup default to that account."))
	rows = append(rows,
		[]map[string]any{kbButton(admText(lang, "✏️ ویرایش تماس پشتیبانی",
			"✏️ Edit support contact"), "adm:edit:contact")},
		[]map[string]any{
			kbButton(admText(lang, "👑 مدیر همین چت باشد", "👑 Make this chat the manager"),
				"adm:alert:here"),
			kbButton(admText(lang, "🔗 کد اتصال مدیر", "🔗 Manager connect code"),
				"adm:alert:code"),
		},
		[]map[string]any{kbButton(admText(lang, "🔄 بررسی دوبارهٔ وضعیت",
			"🔄 Refresh status"), "adm:settings")},
		rt.admBackRow(lang, "adm:home"),
	)
	rt.presentHTML(chatID, strings.Join(lines, "\n"), inlineKeyboard(rows...))
}

func (rt *salesBotRuntime) adminAction(chatID int64, lang string, userID int64, data string) {
	// Round 73: full-panel backup is master-scope only. A reseller
	// bot admin is main admin of their own bot, so isMainAdmin alone
	// let them trigger (and, via ambient salesScope, receive) the
	// master backup archive.
	if rt.ws.salesScope != "" && (data == "adm:backup" || data == "adm:backup:go") {
		rt.refuseExtraAdmin(chatID, lang)
		return
	}
	if mainAdminOnlyCallback(data) && !rt.isMainAdmin(userID) {
		rt.refuseExtraAdmin(chatID, lang)
		return
	}
	u := rt.state.Users[strconv.FormatInt(userID, 10)]
	if rt.shopAdminAction(chatID, lang, u, data) {
		return
	}
	switch {
	case data == "adm:home" || data == "adm:dashboard":
		rt.showAdmin(chatID, lang, userID)
	case data == "adm:pending":
		rt.admShowPending(chatID, lang)
	case data == "adm:requests":
		rt.admShowRequests(chatID, lang, false)
	case data == "adm:support":
		rt.admShowRequests(chatID, lang, true)
	case data == "adm:subs":
		rt.admShowSubs(chatID, lang)
	case data == "adm:users":
		rt.admShowUsers(chatID, lang)
	case data == "adm:reminders":
		sent := rt.sendReminders()
		rt.admResult(chatID, lang, admText(lang,
			fmt.Sprintf("📨 <b>%d یادآوری انقضا ارسال شد.</b>", sent),
			fmt.Sprintf("📨 <b>%d expiry reminders sent.</b>", sent)), "adm:subs")
	case data == "adm:broadcast":
		if u != nil {
			rt.admShowBroadcast(chatID, lang, u)
		}
	case data == "adm:broadcast:send":
		body := ""
		if u != nil && u.SessionState == "adm_input" && u.Session.AdminKind == "broadcast_confirm" {
			body = strings.TrimSpace(u.Session.AdminText)
		}
		if u != nil {
			u.clearSession()
		}
		if body == "" {
			rt.showAdmin(chatID, lang, userID)
			return
		}
		queued, dropped := rt.doBroadcast(body)
		msg := admText(lang,
			fmt.Sprintf("✅ <b>پیام همگانی برای %d کاربر در صف ارسال قرار گرفت.</b>", queued),
			fmt.Sprintf("✅ <b>Broadcast queued for %d users.</b>", queued))
		if dropped > 0 {
			msg += admText(lang,
				fmt.Sprintf("\n⚠️ صف پر بود و %d گیرنده جا ماندند؛ کمی بعد دوباره بفرستید.", dropped),
				fmt.Sprintf("\n⚠️ The queue was full; %d recipients were not queued. Send again shortly.", dropped))
		}
		rt.admResult(chatID, lang, msg, "adm:home")
	case data == "adm:backup":
		rt.admShowBackup(chatID, lang)
	case data == "adm:backup:go":
		// Outside salesBotMu (round 7): building + uploading the
		// archive used to run inline under the lock. The configured
		// check stays synchronous; the work runs in a goroutine on
		// captured values and reports back by message.
		if !rt.ws.backupConfigured() {
			rt.admResult(chatID, lang, admText(lang,
				"⚠️ بکاپ هنوز تنظیم نشده است؛ اول ربات بکاپ و گیرنده‌اش را در تنظیمات پنل (بخش بکاپ) تنظیم کنید، بعد دوباره همین‌جا بزنید.",
				"⚠️ Backup is not set up yet; configure the backup bot and its recipient in the panel backup settings, then tap here again."), "adm:home")
			break
		}
		if !backupSendInFlight.CompareAndSwap(false, true) {
			rt.admResult(chatID, lang, admText(lang,
				"⏳ یک بکاپ در حال ساخت و ارسال است؛ کمی صبر کنید.",
				"⏳ A backup is already being built and sent; please wait."), "adm:home")
			break
		}
		rt.admResult(chatID, lang, admText(lang,
			"⏳ <b>بکاپ در حال ساخت و ارسال است…</b> نتیجه همین‌جا اعلام می‌شود.",
			"⏳ <b>Building and sending the backup…</b> The result will be announced here."), "adm:home")
		ws, token := rt.ws, rt.bot.Token
		go func() {
			defer backupSendInFlight.Store(false)
			err := ws.sendBackupDocument(context.Background())
			ws.recordBackupResult(err)
			text := admText(lang,
				"✅ <b>بکاپ رمزگذاری‌شده با ربات بکاپ ارسال شد.</b>",
				"✅ <b>Encrypted backup sent via the backup bot.</b>")
			if err != nil {
				text = admText(lang,
					"⚠️ ارسال بکاپ ناموفق بود؛ کمی بعد دوباره تلاش کنید.",
					"⚠️ Backup failed; please try again shortly.")
			}
			_ = ws.telegramCall(context.Background(), token, "sendMessage",
				map[string]any{"chat_id": chatID, "text": text, "parse_mode": "HTML"}, nil)
		}()
	case data == "adm:settings":
		rt.admShowSettings(chatID, lang, "")
	case strings.HasPrefix(data, "adm:reply:"):
		reqID, _ := strconv.ParseInt(strings.TrimPrefix(data, "adm:reply:"), 10, 64)
		req, ok := rt.state.Requests[strconv.FormatInt(reqID, 10)]
		if !ok || req.Status != "pending" || req.Kind != "support" || u == nil {
			rt.admShowRequests(chatID, lang, true)
			return
		}
		rt.admStartInput(chatID, lang, u, "reply", strconv.FormatInt(reqID, 10),
			admText(lang, "✏️ پاسخ پشتیبانی", "✏️ Support reply"),
			admText(lang,
				fmt.Sprintf("کاربر: %s\n💬 %s\n\nپاسخ را در یک پیام بفرستید؛ مستقیم برای کاربر ارسال می‌شود.",
					rt.admUserLabel(req.Username, lang), sbTruncateRunes(req.Text, 400)),
				fmt.Sprintf("User: %s\n💬 %s\n\nSend the reply in one message; it goes straight to the user.",
					rt.admUserLabel(req.Username, lang), sbTruncateRunes(req.Text, 400))),
			"adm:support")
	case strings.HasPrefix(data, "adm:block:") || strings.HasPrefix(data, "adm:unblock:"):
		rt.admBlockAction(chatID, lang, data)
	case data == "adm:edit:card":
		if u != nil {
			rt.admStartInput(chatID, lang, u, "card_number", "",
				admText(lang, "💳 ویرایش کارت", "💳 Edit card"),
				admText(lang,
					"مرحلهٔ ۱ از ۲ — شماره کارت جدید را بفرستید (۱۶ تا ۱۹ رقم؛ با یا بدون خط تیره).",
					"Step 1 of 2 — send the new card number (16–19 digits, dashes optional)."),
				"adm:settings")
		}
	case strings.HasPrefix(data, "adm:edit:price:"):
		planID := strings.TrimPrefix(data, "adm:edit:price:")
		plan, ok := rt.planByID(planID)
		if !ok || u == nil {
			rt.admShowSettings(chatID, lang, "")
			return
		}
		label := sbPlanLabel(plan, lang)
		rt.admStartInput(chatID, lang, u, "price", planID,
			admText(lang, "💰 قیمت "+label, "💰 "+label+" price"),
			admText(lang,
				fmt.Sprintf("قیمت فعلی: %s\nقیمت جدید را فقط با عدد بفرستید (تومان). مثال: ۱۵۰۰۰۰",
					sbFormatPrice(plan.Price, lang)),
				fmt.Sprintf("Current price: %s\nSend the new price as a number only (Toman). Example: 150000",
					sbFormatPrice(plan.Price, lang))),
			"adm:settings")
	case data == "adm:edit:contact":
		if u != nil {
			rt.admStartInput(chatID, lang, u, "contact", "",
				admText(lang, "🆘 تماس پشتیبانی", "🆘 Support contact"),
				admText(lang,
					fmt.Sprintf("تماس عمومی فعلی: %s\nنام کاربری جدید را بفرستید؛ مثال: @SupportName\nاین فقط آیدی نمایش‌داده‌شده به خریدار است؛ مدیر تلگرام وصل‌شده تغییری نمی‌کند.",
						rt.contactUsername()),
					fmt.Sprintf("Current public contact: %s\nSend the new username, e.g. @SupportName\nThis is only shown to buyers; the connected manager is unchanged.",
						rt.contactUsername())),
				"adm:settings")
		}
	case data == "adm:alert:here":
		note := admText(lang, "⚠️ ثبت مدیر تلگرام ممکن نشد.",
			"⚠️ Could not register the Telegram manager.")
		if rt.registerAlertChat(chatID) {
			note = admText(lang,
				"✅ از این به بعد تأیید سفارش‌ها، هشدارها، یادآوری تمدید و بکاپ به همین چت می‌رسد.",
				"✅ Order approvals, alerts, renewal reminders and backups will now arrive in this chat.")
		}
		rt.admShowSettings(chatID, lang, note)
	case data == "adm:alert:code":
		code := rt.makeConnectCode()
		text := strings.Join([]string{
			admText(lang, "🔗 <b>اتصال مدیر تلگرام</b>", "🔗 <b>Connect the Telegram manager</b>"),
			"",
			admText(lang,
				fmt.Sprintf("ساده‌ترین راه: با حساب تماس (%s) همین ربات را استارت کنید تا خودکار مدیر شود.", rt.contactUsername()),
				fmt.Sprintf("Easiest: start this bot from the contact account (%s) and it becomes the manager.", rt.contactUsername())),
			admText(lang, "یا این کد یک‌بارمصرف (۱ ساعت اعتبار) را با حساب مدیر در ربات بفرستید:",
				"Or send this one-time code (valid 1 hour) from the manager account in the bot:"),
			"<code>/connect_admin " + sbEsc(code) + "</code>",
		}, "\n")
		rt.presentHTML(chatID, text, inlineKeyboard(rt.admBackRow(lang, "adm:settings")))
	default:
		rt.showAdmin(chatID, lang, userID)
	}
}

func (rt *salesBotRuntime) admBlockAction(chatID int64, lang, data string) {
	go_ := strings.HasPrefix(data, "adm:block:go:")
	unblock := strings.HasPrefix(data, "adm:unblock:")
	target, err := strconv.ParseInt(data[strings.LastIndex(data, ":")+1:], 10, 64)
	if err != nil || target == 0 || rt.isAdmin(target) {
		rt.admShowUsers(chatID, lang)
		return
	}
	label := rt.admUserLabel("", lang)
	if u, ok := rt.state.Users[strconv.FormatInt(target, 10)]; ok {
		label = rt.admUserLabel(u.Username, lang)
	}
	if !go_ && !unblock {
		text := strings.Join([]string{
			admText(lang, "⛔ <b>مسدود کردن کاربر</b>", "⛔ <b>Block user</b>"),
			"",
			admText(lang,
				fmt.Sprintf("👤 %s دیگر نمی‌تواند از ربات استفاده کند.\nهر وقت خواستید از بخش کاربران رفع مسدودی می‌کنید.\n\nمسدود شود؟", label),
				fmt.Sprintf("👤 %s will no longer be able to use the bot.\nYou can unblock them anytime from Users.\n\nBlock them?", label)),
		}, "\n")
		rt.presentHTML(chatID, text, inlineKeyboard(
			[]map[string]any{kbButton(admText(lang, "⛔ بله، مسدود شود",
				"⛔ Yes, block"), "adm:block:go:"+strconv.FormatInt(target, 10))},
			rt.admBackRow(lang, "adm:users"),
		))
		return
	}
	if unblock {
		delete(rt.state.BlockedUsers, strconv.FormatInt(target, 10))
	} else {
		rt.state.BlockedUsers[strconv.FormatInt(target, 10)] = true
		if bu, ok := rt.state.Users[strconv.FormatInt(target, 10)]; ok {
			bu.clearSession()
		}
	}
	rt.saveState()
	note := admText(lang, "⛔ "+label+" مسدود شد.", "⛔ "+label+" blocked.")
	if unblock {
		note = admText(lang, "✅ مسدودی "+label+" برداشته شد.",
			"✅ "+label+" unblocked.")
	}
	rt.admResult(chatID, lang, "<b>"+sbEsc(note)+"</b>", "adm:users")
}

// handleAdminInput is one typed step of an admin flow; invalid input
// re-prompts with the same guide instead of dropping the flow. The
// prompt message is edited in place into the preview/result.
func (rt *salesBotRuntime) handleAdminInput(chatID int64, lang string, u *salesBotUser, text string) {
	if mainAdminOnlyInputKind(u.Session.AdminKind) && !rt.isMainAdmin(u.ID) {
		u.clearSession()
		rt.refuseExtraAdmin(chatID, lang)
		return
	}
	kind := u.Session.AdminKind
	target := u.Session.AdminTarget
	back := u.Session.AdminBack
	if back == "" {
		back = "adm:home"
	}
	if u.Session.AdminMsgID != 0 {
		rt.editChatID, rt.editMsgID = chatID, u.Session.AdminMsgID
	}
	body := strings.TrimSpace(text)
	retry := func(title, guide string) {
		keep := u.Session
		rt.admStartInput(chatID, lang, u, kind, target, title, guide, back)
		u.Session.AdminMsgID = keep.AdminMsgID
		// Round 85: keep the accumulated multi-step input.
		// Dropping AdminText here meant one invalid answer
		// mid-flow (coupon, panel product, …) wiped every
		// earlier step and the flow could never complete.
		u.Session.AdminText = keep.AdminText
		rt.saveState()
	}
	switch kind {
	case "broadcast":
		if body == "" {
			retry(admText(lang, "📣 پیام همگانی", "📣 Broadcast"),
				admText(lang, "⚠️ متن خالی است؛ متن پیام را بفرستید.",
					"⚠️ Empty text; send the message text."))
			return
		}
		if len([]rune(body)) > 4000 {
			retry(admText(lang, "📣 پیام همگانی", "📣 Broadcast"),
				admText(lang, "⚠️ متن خیلی بلند است (حداکثر ۴۰۰۰ نویسه)؛ کوتاه‌ترش کنید.",
					"⚠️ Too long (max 4000 characters); shorten it."))
			return
		}
		u.Session.AdminKind = "broadcast_confirm"
		u.Session.AdminText = body
		rt.touchSession(u)
		rt.saveState()
		rt.admBroadcastPreview(chatID, lang, body)
	case "reply":
		if body == "" {
			retry(admText(lang, "✏️ پاسخ پشتیبانی", "✏️ Support reply"),
				admText(lang, "⚠️ پاسخ خالی است؛ متن پاسخ را بفرستید.",
					"⚠️ Empty reply; send the reply text."))
			return
		}
		reqID, _ := strconv.ParseInt(target, 10, 64)
		note := rt.doReply(reqID, body, u.ID, lang)
		u.clearSession()
		rt.admResult(chatID, lang, "<b>"+sbEsc(note)+"</b>", "adm:support")
	case "card_number":
		if !sbValidCard(body) {
			retry(admText(lang, "💳 ویرایش کارت", "💳 Edit card"),
				admText(lang, "⚠️ شماره کارت معتبر نیست؛ ۱۶ تا ۱۹ رقم بفرستید.",
					"⚠️ Invalid card number; send 16–19 digits."))
			return
		}
		keepMsg := u.Session.AdminMsgID
		rt.admStartInput(chatID, lang, u, "card_holder", sbGroupedCard(body),
			admText(lang, "💳 ویرایش کارت", "💳 Edit card"),
			admText(lang, "مرحلهٔ ۲ از ۲ — نام صاحب کارت را بفرستید.",
				"Step 2 of 2 — send the card holder name."),
			"adm:settings")
		u.Session.AdminMsgID = keepMsg
		rt.saveState()
	case "card_holder":
		if body == "" {
			retry(admText(lang, "💳 ویرایش کارت", "💳 Edit card"),
				admText(lang, "⚠️ نام صاحب کارت را بفرستید.",
					"⚠️ Send the card holder name."))
			return
		}
		prevCard, prevHolder := rt.bot.CardNumber, rt.bot.CardHolder
		rt.bot.CardNumber = target
		rt.bot.CardHolder = body
		u.clearSession()
		if err := rt.saveBot(); err != nil {
			rt.bot.CardNumber, rt.bot.CardHolder = prevCard, prevHolder
			rt.admShowSettings(chatID, lang, admText(lang,
				"⚠️ ذخیرهٔ کارت انجام نشد؛ کارت قبلی ماند. دوباره تلاش کنید.",
				"⚠️ The card could not be saved; the old card stands. Please try again."))
			return
		}
		rt.admShowSettings(chatID, lang, admText(lang,
			"✅ کارت‌به‌کارت به‌روز شد.", "✅ Card-to-card updated."))
	case "price":
		amount, ok := sbParseAmount(body)
		if !ok {
			retry(admText(lang, "💰 قیمت پلن", "💰 Plan price"),
				admText(lang, "⚠️ قیمت معتبر نیست؛ فقط عدد بفرستید (تومان). مثال: ۱۵۰۰۰۰",
					"⚠️ Invalid price; send a number only (Toman). Example: 150000"))
			return
		}
		note := rt.setPriceValue(target, amount, lang)
		u.clearSession()
		rt.admShowSettings(chatID, lang, note)
	case "contact":
		note, ok := rt.setContactValue(body, lang)
		if !ok {
			retry(admText(lang, "🆘 تماس پشتیبانی", "🆘 Support contact"), note)
			return
		}
		u.clearSession()
		rt.admShowSettings(chatID, lang, note)
	default:
		if rt.shopAdminInput(chatID, lang, u, kind, target, body, retry) {
			return
		}
		u.clearSession()
		rt.showAdmin(chatID, lang, u.ID)
	}
}

// --- admin action cores (shared by buttons and hidden shortcuts) ------------------------------

func (rt *salesBotRuntime) doReply(reqID int64, body string, adminID int64, lang string) string {
	req, ok := rt.state.Requests[strconv.FormatInt(reqID, 10)]
	if !ok {
		return admText(lang, "درخواست پیدا نشد.", "Request not found.")
	}
	if req.Status != "pending" {
		return admText(lang, "این درخواست قبلاً پاسخ داده شده است.",
			"This request was already answered.")
	}
	buyerLang := rt.langOf(req.TelegramUserID)
	replyTemplate := rt.cfg.ReplyEN
	if buyerLang == "fa" {
		replyTemplate = rt.cfg.ReplyFA
	}
	replyText := sbApplyTemplate(replyTemplate, sbEsc(sbTruncateRunes(body, 3000)))
	if err := rt.sendHTML(req.TelegramUserID, replyText,
		inlineKeyboard(
			[]map[string]any{kbButton(sbTr(buyerLang, "menu_support"), "menu:support")},
			sbMainRow(buyerLang),
		)); err != nil {
		return admText(lang, "⚠️ ارسال پاسخ ناموفق بود.",
			"⚠️ Sending the reply failed.")
	}
	req.Status = "answered"
	req.DecidedBy = rt.decidedBy(adminID)
	req.DecidedAt = rt.now
	req.UpdatedAt = rt.now
	rt.saveState()
	return admText(lang, "✅ پاسخ برای کاربر ارسال شد.", "✅ Reply sent to the user.")
}

func sbApplyTemplate(template, message string) string {
	if strings.Contains(template, "{message}") {
		return strings.ReplaceAll(template, "{message}", message)
	}
	if strings.TrimSpace(template) == "" {
		return message
	}
	return template + "\n\n" + message
}

// doBroadcast enqueues one rendered message per recipient and
// returns (queued, dropped). Sending is the broadcast worker's
// job, outside salesBotMu and outside this request (round 6).
func (rt *salesBotRuntime) doBroadcast(body string) (int, int) {
	queued, dropped := 0, 0
	seen := map[int64]bool{}
	for _, u := range rt.admBroadcastRecipients() {
		if seen[u.ID] {
			continue
		}
		seen[u.ID] = true
		template := rt.cfg.BroadcastEN
		if rt.langOf(u.ID) == "fa" {
			template = rt.cfg.BroadcastFA
		}
		text := sbTruncateRunes(sbApplyTemplate(template, body), 4096)
		if rt.enqueueBroadcast(u.ID, text) {
			queued++
		} else {
			dropped++
		}
	}
	if queued > 0 {
		if rt.ws != nil {
			rt.ws.registerBroadcastScope(rt.ws.salesScope)
		}
	}
	return queued, dropped
}

func (rt *salesBotRuntime) setPriceValue(planID string, price int64, lang string) string {
	for i := range rt.bot.Plans {
		if rt.bot.Plans[i].ID != planID {
			continue
		}
		prevPrice, prevUpdated := rt.bot.Plans[i].Price, rt.bot.PlansUpdatedAt
		rt.bot.Plans[i].Price = price
		rt.bot.PlansUpdatedAt = rt.now
		if err := rt.saveBot(); err != nil {
			rt.bot.Plans[i].Price, rt.bot.PlansUpdatedAt = prevPrice, prevUpdated
			return admText(lang,
				"⚠️ ذخیرهٔ قیمت انجام نشد؛ قیمت قبلی ماند. دوباره تلاش کنید.",
				"⚠️ The price could not be saved; the old price stands. Please try again.")
		}
		label := sbPlanLabel(rt.bot.Plans[i], lang)
		return admText(lang,
			fmt.Sprintf("✅ قیمت %s شد %s.", label, sbFormatPrice(price, lang)),
			fmt.Sprintf("✅ %s price is now %s.", label, sbFormatPrice(price, lang)))
	}
	return admText(lang, "⚠️ این پلن پیدا نشد.", "⚠️ Plan not found.")
}

func (rt *salesBotRuntime) setContactValue(value, lang string) (string, bool) {
	contact := strings.TrimSpace(value)
	if !strings.HasPrefix(contact, "@") {
		contact = "@" + contact
	}
	if !regexp.MustCompile(`^@[A-Za-z0-9_]{5,32}$`).MatchString(contact) {
		return admText(lang,
			"⚠️ نام کاربری معتبر نیست؛ مثل @SupportName بفرستید.",
			"⚠️ Invalid username; send it like @SupportName."), false
	}
	changed := !strings.EqualFold(contact, rt.contactUsername())
	prevContact := rt.bot.RenewalContact
	rt.bot.RenewalContact = contact
	if err := rt.saveBot(); err != nil {
		rt.bot.RenewalContact = prevContact
		return admText(lang,
			"⚠️ ذخیرهٔ تماس پشتیبانی انجام نشد؛ تماس قبلی ماند. دوباره تلاش کنید.",
			"⚠️ The support contact could not be saved; the old contact stands. Please try again."), true
	}
	note := admText(lang, "✅ تماس پشتیبانی شد: "+contact,
		"✅ Support contact is now "+contact)
	if changed {
		// Display contact only: the connected manager is unchanged.
		note += admText(lang,
			"\nمدیر تلگرام وصل‌شده تغییری نکرد؛ برای عوض‌کردن گیرنده از پنل «اتصال مدیر» را بزنید.",
			"\nThe connected Telegram manager is unchanged; reconnect from the panel to change the recipient.")
	}
	return note, true
}

// --- hidden command shortcuts (same screens/cores, never listed) ------------------------------

func (rt *salesBotRuntime) adminReply(chatID int64, text string, adminID int64, lang string) {
	parts := strings.SplitN(text, " ", 3)
	fields := strings.Fields(text)
	if len(fields) < 3 {
		rt.admShowRequests(chatID, lang, true)
		return
	}
	reqID, err := strconv.ParseInt(fields[1], 10, 64)
	if err != nil {
		rt.admShowRequests(chatID, lang, true)
		return
	}
	body := ""
	if len(parts) == 3 {
		body = parts[2]
	} else {
		body = strings.Join(fields[2:], " ")
	}
	note := rt.doReply(reqID, body, adminID, lang)
	rt.admResult(chatID, lang, "<b>"+sbEsc(note)+"</b>", "adm:support")
}

func (rt *salesBotRuntime) adminSetPrice(chatID int64, text, lang string) {
	fields := strings.Fields(text)
	if len(fields) < 3 {
		rt.admShowSettings(chatID, lang, "")
		return
	}
	price, err := strconv.ParseInt(sbNormalizeDigits(fields[2]), 10, 64)
	if err != nil || price <= 0 || price > 1000000000000 {
		rt.admShowSettings(chatID, lang, admText(lang,
			"⚠️ قیمت معتبر نیست.", "⚠️ Invalid price."))
		return
	}
	for i := range rt.bot.Plans {
		if rt.bot.Plans[i].ID != fields[1] {
			continue
		}
		days, quota := rt.bot.Plans[i].Days, rt.bot.Plans[i].TrafficGB
		if len(fields) > 3 {
			v, err := strconv.Atoi(fields[3])
			if err != nil || v < 0 || v > 3650 {
				rt.admShowSettings(chatID, lang, admText(lang,
					"⚠️ مدت معتبر نیست.", "⚠️ Invalid duration."))
				return
			}
			days = v
		}
		if len(fields) > 4 {
			v, err := strconv.ParseFloat(fields[4], 64)
			if err != nil || v < 0 || v > 100000 {
				rt.admShowSettings(chatID, lang, admText(lang,
					"⚠️ حجم معتبر نیست.", "⚠️ Invalid volume."))
				return
			}
			quota = v
		}
		prevPlan, prevUpdated := rt.bot.Plans[i], rt.bot.PlansUpdatedAt
		rt.bot.Plans[i].Price = price
		rt.bot.Plans[i].Days = days
		rt.bot.Plans[i].TrafficGB = quota
		rt.bot.PlansUpdatedAt = rt.now
		if err := rt.saveBot(); err != nil {
			rt.bot.Plans[i], rt.bot.PlansUpdatedAt = prevPlan, prevUpdated
			rt.admShowSettings(chatID, lang, admText(lang,
				"⚠️ ذخیرهٔ پلن انجام نشد؛ مقادیر قبلی ماند. دوباره تلاش کنید.",
				"⚠️ The plan could not be saved; the old values stand. Please try again."))
			return
		}
		rt.admShowSettings(chatID, lang, admText(lang,
			fmt.Sprintf("✅ قیمت %s شد %s.", sbPlanLabel(rt.bot.Plans[i], lang),
				sbFormatPrice(price, lang)),
			fmt.Sprintf("✅ %s price is now %s.", sbPlanLabel(rt.bot.Plans[i], lang),
				sbFormatPrice(price, lang))))
		return
	}
	rt.admShowSettings(chatID, lang, admText(lang,
		"⚠️ این پلن پیدا نشد.", "⚠️ Plan not found."))
}

func (rt *salesBotRuntime) adminSetAlert(chatID int64, tg *tgUser, text, command, lang string) {
	fields := strings.Fields(text)
	value := ""
	if len(fields) > 1 {
		value = fields[1]
	}
	if value == "" && command == "/setcontact" {
		rt.admShowSettings(chatID, lang, "")
		return
	}
	if value == "" {
		note := admText(lang, "⚠️ ثبت مدیر تلگرام ممکن نشد.",
			"⚠️ Could not register the Telegram manager.")
		if rt.registerAlertChat(chatID) {
			note = admText(lang,
				"✅ از این به بعد تأیید سفارش‌ها، هشدارها، یادآوری تمدید و بکاپ به همین چت می‌رسد.",
				"✅ Order approvals, alerts, renewal reminders and backups will now arrive in this chat.")
		}
		rt.admShowSettings(chatID, lang, note)
		return
	}
	if id, err := strconv.ParseInt(value, 10, 64); err == nil && id != 0 {
		if !rt.registerAlertChat(id) {
			rt.admShowSettings(chatID, lang, admText(lang,
				"⚠️ ثبت مدیر تلگرام ممکن نشد.", "⚠️ Could not register the Telegram manager."))
			return
		}
		rt.admShowSettings(chatID, lang, admText(lang,
			"✅ مدیر تلگرام تنظیم شد.", "✅ Telegram manager updated."))
		return
	}
	note, _ := rt.setContactValue(value, lang)
	rt.admShowSettings(chatID, lang, note)
}

func (rt *salesBotRuntime) adminBroadcast(chatID int64, text, lang string, u *salesBotUser) {
	body := strings.TrimSpace(strings.TrimPrefix(text, "/broadcast"))
	if strings.HasPrefix(body, "@") {
		if i := strings.Index(body, " "); i >= 0 {
			body = strings.TrimSpace(body[i+1:])
		} else {
			body = ""
		}
	}
	if body == "" {
		if u != nil {
			rt.admShowBroadcast(chatID, lang, u)
		}
		return
	}
	// Even the shortcut asks for confirmation before sending.
	if u != nil {
		u.SessionState = "adm_input"
		u.Session = salesBotSession{AdminKind: "broadcast_confirm", AdminText: body}
		rt.touchSession(u)
		rt.saveState()
	}
	rt.admBroadcastPreview(chatID, lang, body)
}

// --- expiry reminders (internal scheduler) ------------------------------------------------------

var salesBotReminderDays = []int64{7, 3, 1}

// reminderJob is one due expiry reminder, collected under
// salesBotMu and delivered outside it: the network sends used to
// run under the lock, stalling every bot update behind Telegram
// latency for the whole reminder batch.
type reminderJob struct {
	key      string
	chatID   int64
	text     string
	keyboard any
	alertID  int64
	alert    string
}

// sendSalesBotReminders is the scheduler entry point. It manages
// salesBotMu itself: collect+mark under the lock, deliver outside
// it, unmark failures under the lock for the next pass.
func (ws *WebServer) sendSalesBotReminders(ctx context.Context, bot salesBotSettings) int {
	ws.salesBotMu.Lock()
	rt := ws.newSalesBotRuntime(ctx, bot)
	jobs := rt.collectReminders()
	rt.runDueShopJobs()
	_ = rt.saveState()
	ws.salesBotMu.Unlock()
	// Broadcast delivery is the worker's job, outside the lock.
	ws.registerBroadcastScope("")

	sent := 0
	var failed []string
	for _, job := range jobs {
		if err := rt.sendHTML(job.chatID, job.text, job.keyboard); err != nil {
			failed = append(failed, job.key)
			continue
		}
		sent++
		if job.alertID != 0 {
			_ = rt.send(job.alertID, job.alert, nil)
		}
	}
	if len(failed) > 0 {
		ws.salesBotMu.Lock()
		fresh := ws.loadSalesBotState()
		for _, key := range failed {
			delete(fresh.Reminders, key)
		}
		_ = ws.saveSalesBotState(fresh)
		ws.salesBotMu.Unlock()
	}
	return sent
}

// sendReminders is the admin-button path (already under the lock):
// collect and deliver inline, unmarking failures.
func (rt *salesBotRuntime) sendReminders() int {
	jobs := rt.collectReminders()
	sent := 0
	for _, job := range jobs {
		if err := rt.sendHTML(job.chatID, job.text, job.keyboard); err != nil {
			delete(rt.state.Reminders, job.key)
			continue
		}
		sent++
		if job.alertID != 0 {
			_ = rt.send(job.alertID, job.alert, nil)
		}
	}
	if len(jobs) > 0 {
		_ = rt.saveState()
	}
	return sent
}

// collectReminders marks due reminders as sent (dedupe) and
// returns them for delivery. Caller holds salesBotMu.
func (rt *salesBotRuntime) collectReminders() []reminderJob {
	var jobs []reminderJob
	for _, sub := range rt.state.Subscriptions {
		expiry := sub.ExpiresAt
		if rt.ws.clients != nil {
			if client, err := rt.ws.clients.GetClient(sub.PanelClientID); err == nil && !client.ExpiresAt.IsZero() {
				expiry = client.ExpiresAt.Unix()
				sub.ExpiresAt = expiry
				sub.UpdatedAt = rt.now
			}
		}
		maxDay := int64(7)
		for _, d := range rt.reminderDays() {
			if d > maxDay {
				maxDay = d
			}
		}
		if expiry <= rt.now || expiry > rt.now+maxDay*86400 {
			continue
		}
		daysLeft := (expiry - rt.now + 86399) / 86400
		if daysLeft < 1 {
			daysLeft = 1
		}
		var bucket int64
		for _, d := range rt.reminderDays() {
			if daysLeft <= d {
				bucket = d
			}
		}
		if bucket == 0 {
			continue
		}
		key := fmt.Sprintf("%s|%d|%d", sub.PanelClientID, bucket, expiry)
		if _, done := rt.state.Reminders[key]; done {
			continue
		}
		lang := rt.langOf(sub.TelegramUserID)
		custom := rt.cfg.RenewalMessageEN
		if lang == "fa" {
			custom = rt.cfg.RenewalMessageFA
		}
		var text string
		if strings.TrimSpace(custom) != "" {
			text = sbEsc(strings.NewReplacer(
				"{plan}", sbProfileLabel(sub.Profile, lang),
				"{days}", strconv.FormatInt(daysLeft, 10),
				"{expiry}", sbFmtDate(expiry),
			).Replace(custom))
		} else {
			text = fmt.Sprintf(sbTr(lang, "reminder"), sbEsc(sbProfileLabel(sub.Profile, lang)), daysLeft, sbFmtDate(expiry))
		}
		rt.state.Reminders[key] = rt.now
		jobs = append(jobs, reminderJob{
			key: key, chatID: sub.TelegramUserID, text: text,
			keyboard: inlineKeyboard(
				[]map[string]any{kbButton(sbTr(lang, "menu_renew"), "renewsub:"+sub.PanelClientID)},
				[]map[string]any{kbButton(sbTr(lang, "menu_support"), "menu:support"),
					kbButton(sbTr(lang, "main_menu"), "menu:main")},
			),
			alertID: rt.alertChatID(),
			alert: fmt.Sprintf("⏰ یادآوری تمدید اشتراک %s: %d روز تا انقضا (%s)",
				sub.PanelClientID, daysLeft, sbFmtDate(expiry)),
		})
	}
	return jobs
}

// orderEffectiveMaxClients resolves the snapshotted device cap
// (round 81): legacy orders without a snapshot deliver 1, a
// reseller scope caps at 5 and master at 16.
func orderEffectiveMaxClients(order *salesBotOrder, resellerScope bool) int {
	n := order.MaxClients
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

// planStockExhausted reports whether a plan's stock cap is used
// up by reserving orders (round 81). Awaiting-payment gateway
// orders reserve too, so stock cannot be bypassed through an
// unpaid checkout; rejected/expired orders free their slot.
func (rt *salesBotRuntime) planStockExhausted(plan service.SalesPlan) bool {
	return rt.planStockExhaustedExcluding(plan, "")
}

// planStockExhaustedExcluding is planStockExhausted without
// counting excludeID (round 82): a resend/approve re-check of an
// order that already holds (or held) a slot must not count the
// order against itself. Renewal orders never consume stock —
// checkout exempts them, so counting them would let renewals
// exhaust the cap for new buyers.
func (rt *salesBotRuntime) planStockExhaustedExcluding(plan service.SalesPlan, excludeID string) bool {
	if plan.StockLimit <= 0 {
		return false
	}
	used := 0
	for _, o := range rt.state.Orders {
		if o == nil || o.ID == excludeID || o.PlanID != plan.ID ||
			o.Kind == "renewal" {
			continue
		}
		switch o.Status {
		case "pending", "awaiting_payment", "provisioning", "approved":
			used++
		}
	}
	return used >= plan.StockLimit
}

// orderStockExhausted reports whether re-entering/approving this
// order would exceed its plan's stock cap (round 82). Only new
// subscription orders consume stock; renewal, top-up and panel
// orders are exempt. The plan is looked up in the raw catalogue
// (not enabledPlans) so a plan disabled after the order was
// placed still enforces its cap; an unknown plan has no cap to
// enforce. The order itself is never counted.
func (rt *salesBotRuntime) orderStockExhausted(order *salesBotOrder) bool {
	if order == nil || order.Kind != "new" || order.PlanID == "" {
		return false
	}
	for _, plans := range [][]service.SalesPlan{rt.cfg.Plans, rt.bot.Plans} {
		for _, plan := range plans {
			if plan.ID == order.PlanID {
				return rt.planStockExhaustedExcluding(plan, order.ID)
			}
		}
	}
	return false
}
