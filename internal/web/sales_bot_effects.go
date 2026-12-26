package web

import (
	"encoding/json"
	"strings"
)

// Telegram message effects + reactions catalogues.
//
// Effects: the full animated message-effect set Telegram publishes
// (messages.getAvailableEffects, animated entries). The first six
// are free for every bot; the rest are Premium effects — a bot
// whose owner has no Premium may be refused by Telegram, and every
// send path falls back to the same message without an effect
// (telegramSend / flushTelegramSends), so selecting one can never
// lose the message. Stored per shop scope (master and each
// reseller bot have their own salesShopConfig), section -> effect
// id, "off" = explicitly disabled, absent = default (main menu
// fire, everything else off).
//
// Reactions: the exact ReactionTypeEmoji list from the Bot API
// (73 emoji); anything else is refused by Telegram, so the picker
// and the runtime both validate against this list and an unknown
// stored value simply means no reaction.

type telegramEffect struct {
	Emoji string
	ID    string
	FA    string
	EN    string
	Cat   string
	Free  bool
}

var telegramEffects = []telegramEffect{
	{"🔥", "5104841245755180586", "آتش", "Fire", "symbols", true},
	{"👍", "5107584321108051014", "پسندیدن", "Thumbs up", "hands", true},
	{"👎", "5104858069142078462", "نپسندیدن", "Thumbs down", "hands", true},
	{"❤", "5159385139981059251", "قلب", "Heart", "hearts", true},
	{"🎉", "5046509860389126442", "جشن", "Party popper", "celebration", true},
	{"💩", "5046589136895476101", "مدفوع", "Poop", "funny", true},
	{"🥰", "5170169077011841524", "عاشق", "Smiling face with hearts", "faces", false},
	{"👏", "5170166362592510656", "تشویق", "Clapping hands", "hands", false},
	{"😁", "5048771083361059460", "خنده", "Grinning face", "faces", false},
	{"🤔", "5170257231215591956", "فکر کردن", "Thinking face", "faces", false},
	{"🤯", "5158936234294248618", "انفجار ذهن", "Exploding head", "faces", false},
	{"😱", "4967494041374556629", "ترس و جیغ", "Screaming face", "faces", false},
	{"🤬", "5170149264327704981", "عصبانی", "Swearing face", "faces", false},
	{"😢", "5046551865169281494", "گریه", "Crying face", "faces", false},
	{"🤩", "5161554034041029689", "ستاره‌ای", "Star-struck", "faces", false},
	{"🤮", "5125503964049048317", "تهوع", "Vomiting face", "faces", false},
	{"🙏", "5066712811023894584", "دعا و خواهش", "Folded hands", "hands", false},
	{"👌", "5066947642655769508", "اوکی", "OK hand", "hands", false},
	{"🕊", "5095856784057303751", "کبوتر", "Dove", "animals", false},
	{"🤡", "4988252812317033130", "دلقک", "Clown face", "faces", false},
	{"🥱", "4988134357119009237", "خمیازه", "Yawning face", "faces", false},
	{"🥴", "4927250902185673331", "گیج", "Woozy face", "faces", false},
	{"😍", "5066779159678682060", "قلب‌چشم", "Heart-eyes", "faces", false},
	{"🐳", "5075655057488217321", "نهنگ", "Whale", "animals", false},
	{"❤‍🔥", "5066576334143095943", "قلب آتشین", "Heart on fire", "hearts", false},
	{"🌚", "4961155507164283482", "ماه", "New moon face", "symbols", false},
	{"🌭", "4961017943656759969", "هات‌داگ", "Hot dog", "food", false},
	{"💯", "4962976753686414048", "صد امتیاز", "Hundred points", "symbols", false},
	{"🤣", "5066993302453093673", "خندهٔ غلتان", "Rolling on the floor laughing", "faces", false},
	{"⚡", "5123236135417415011", "برق", "High voltage", "symbols", false},
	{"🍌", "5123233223429587601", "موز", "Banana", "food", false},
	{"🏆", "5123046001510188023", "جام قهرمانی", "Trophy", "objects", false},
	{"💔", "5123265598893064880", "قلب شکسته", "Broken heart", "hearts", false},
	{"🤨", "5122846324185629167", "ابرو بالا", "Raised eyebrow", "faces", false},
	{"😐", "5066978240002786236", "خنثی", "Neutral face", "faces", false},
	{"🍓", "4961016393173566021", "توت‌فرنگی", "Strawberry", "food", false},
	{"🍾", "4961122255527478034", "بطری جشن", "Champagne bottle", "celebration", false},
	{"💋", "4963232093787128618", "بوسه", "Kiss mark", "hearts", false},
	{"🖕", "4961092903720977544", "انگشت وسط", "Middle finger", "hands", false},
	{"😈", "4960944078809203417", "شیطان", "Smiling face with horns", "faces", false},
	{"😴", "5109477370893435421", "خواب", "Sleepy face", "faces", false},
	{"😭", "5069111056337470630", "گریهٔ شدید", "Loudly crying face", "faces", false},
	{"🤓", "5107633812016202563", "درس‌خوان", "Nerd face", "faces", false},
	{"👻", "5107144215809229474", "روح", "Ghost", "funny", false},
	{"👨‍💻", "5107153978269893301", "برنامه‌نویس", "Technologist", "people", false},
	{"👀", "5107400329004058326", "چشم‌ها", "Eyes", "symbols", false},
	{"🎃", "5107491876231971605", "کدو هالووین", "Jack-o-lantern", "celebration", false},
	{"🙈", "4913625371842183765", "میمون ندیدن", "See-no-evil monkey", "animals", false},
	{"😇", "4913435779100836551", "فرشته", "Smiling face with halo", "faces", false},
	{"😨", "4913510691920413388", "نگران", "Fearful face", "faces", false},
	{"🤝", "4916165059018752691", "دست دادن", "Handshake", "hands", false},
	{"✍", "4913460264709391187", "نوشتن", "Writing hand", "hands", false},
	{"🤗", "4913445953878360935", "بغل", "Hugging face", "faces", false},
	{"🫡", "4913930782671635058", "احترام نظامی", "Saluting face", "faces", false},
	{"🎅", "4990285736302346915", "بابانوئل", "Santa Claus", "celebration", false},
	{"🎄", "5066610182780355771", "درخت کریسمس", "Christmas tree", "celebration", false},
	{"☃", "4989997728680380153", "آدم‌برفی", "Snowman", "celebration", false},
	{"💅", "5003596415478268711", "لاک ناخن", "Nail polish", "objects", false},
	{"🤪", "5006239241999483552", "دیوانه", "Zany face", "faces", false},
	{"🗿", "5006084210859967333", "مجسمهٔ موآی", "Moai statue", "objects", false},
	{"🆒", "5006150512270115734", "کول", "Cool button", "symbols", false},
	{"💘", "5089139004234793667", "قلب تیرخورده", "Heart with arrow", "hearts", false},
	{"🙉", "5089358816366035753", "میمون نشنیدن", "Hear-no-evil monkey", "animals", false},
	{"🦄", "5089416218603946547", "تک‌شاخ", "Unicorn", "animals", false},
	{"😘", "5159305906424382943", "بوسه فرستادن", "Blowing a kiss", "faces", false},
	{"💊", "5089598484131087029", "قرص", "Pill", "objects", false},
	{"🙊", "5089447945527362129", "میمون نگفتن", "Speak-no-evil monkey", "animals", false},
	{"😎", "4925230459375322151", "عینک آفتابی", "Sunglasses face", "faces", false},
	{"👾", "4927184970142712981", "هیولای بازی", "Alien monster", "funny", false},
	{"🤷", "5068838802655544199", "شانه بالا انداختن", "Shrugging person", "people", false},
	{"🤷‍♂", "5069188799540495289", "مرد شانه‌بالا", "Shrugging man", "people", false},
	{"🤷‍♀", "5066849184825475891", "زن شانه‌بالا", "Shrugging woman", "people", false},
	{"😡", "4925068178331010095", "خشمگین", "Enraged face", "faces", false},
	{"😂", "5127791914602463817", "اشک خنده", "Tears of joy", "faces", false},
	{"☝", "5071394291016795490", "اشاره به بالا", "Pointing up", "hands", false},
	{"✅", "5087137729863484424", "تیک تأیید", "Check mark button", "symbols", false},
	{"✌", "5067074180982244082", "پیروزی", "Victory hand", "hands", false},
	{"✨", "5089460564141278042", "درخشش", "Sparkles", "symbols", false},
	{"❄", "5066795381770158548", "برف", "Snowflake", "symbols", false},
	{"🎂", "5134366251107222485", "کیک تولد", "Birthday cake", "celebration", false},
	{"🎆", "5044101728060834560", "آتش‌بازی", "Fireworks", "celebration", false},
	{"🎈", "5046284769743077765", "بادکنک", "Balloon", "celebration", false},
	{"🎊", "5041819580008236993", "کنفتی", "Confetti ball", "celebration", false},
	{"🏴‍☠", "5089131707085358138", "پرچم دزد دریایی", "Pirate flag", "symbols", false},
	{"🐾", "5091878604959122376", "رد پنجه", "Paw prints", "animals", false},
	{"👅", "5071259338849387492", "زبان", "Tongue", "funny", false},
	{"👋", "5089234812070265877", "دست تکان دادن", "Waving hand", "hands", false},
	{"👑", "5089422278802801345", "تاج", "Crown", "objects", false},
	{"👮‍♂", "5026104105693611449", "پلیس", "Police officer", "people", false},
	{"💃", "5026437541184668623", "رقص زن", "Woman dancing", "people", false},
	{"💎", "4965608262968804599", "الماس", "Gem stone", "objects", false},
	{"💐", "5026421185949205937", "دسته‌گل", "Bouquet", "objects", false},
	{"💥", "5121096477199827757", "انفجار", "Collision", "symbols", false},
	{"💸", "5125520873335292348", "پول پرنده", "Money with wings", "objects", false},
	{"🔝", "5089434807222403861", "بالا", "Top arrow", "symbols", false},
	{"🔞", "5089216884876772391", "بالای ۱۸ سال", "No one under eighteen", "symbols", false},
	{"🕺", "5026494110198924646", "رقص مرد", "Man dancing", "people", false},
	{"🖖", "5091606991227323336", "سلام ولکان", "Vulcan salute", "hands", false},
	{"😊", "4965357582907606094", "لبخند", "Smiling face", "faces", false},
	{"😫", "5089524022283076814", "خسته", "Tired face", "faces", false},
	{"😵‍💫", "5089594618660520655", "سرگیجه", "Face with spiral eyes", "faces", false},
	{"🤌", "5041854420782941263", "انگشت ایتالیایی", "Pinched fingers", "hands", false},
	{"🤍", "5055413967543861653", "قلب سفید", "White heart", "hearts", false},
	{"🤎", "5055664432856695007", "قلب قهوه‌ای", "Brown heart", "hearts", false},
	{"🤑", "5026331292283700185", "پول‌دوست", "Money-mouth face", "faces", false},
	{"🤒", "5071299733016806207", "بیمار", "Face with thermometer", "faces", false},
	{"🤕", "5086991627960976320", "زخمی", "Face with head-bandage", "faces", false},
	{"🤘", "5071309894909428639", "شاخ راک", "Sign of the horns", "hands", false},
	{"🤥", "5066635132245378011", "دروغگو", "Lying face", "faces", false},
	{"🤦‍♂", "5091342528616072685", "دست‌به‌صورت", "Man facepalming", "people", false},
	{"🤭", "5120906893048415743", "خندهٔ پنهان", "Hand over mouth", "faces", false},
	{"🥳", "5089343350188802996", "جشن گرفتن", "Partying face", "faces", false},
	{"🥵", "5120948558526153760", "داغ", "Hot face", "faces", false},
	{"🥶", "5026486074315113392", "یخ‌زده", "Cold face", "faces", false},
	{"🪩", "5136788470928245857", "توپ دیسکو", "Mirror ball", "celebration", false},
	{"🫠", "5068809425079239498", "ذوب‌شده", "Melting face", "faces", false},
	{"🫦", "5091663800759747631", "گاز گرفتن لب", "Biting lip", "funny", false},
	{"🫨", "5089613774214660825", "لرزان", "Shaking face", "faces", false},
	{"🫵", "5026435775953109827", "اشاره به تو", "Pointing at viewer", "hands", false},
	{"🫶", "4967721189309940952", "قلب دستی", "Heart hands", "hearts", false},
	{"🍑", "5089178556588622814", "هلو", "Peach", "food", false},
	{"🍆", "5091705285848859672", "بادمجان", "Eggplant", "food", false},
}

const telegramEffectFireID = "5104841245755180586"

// effectSections are the bot screens an operator can attach a
// message effect to, in panel order.
var effectSections = []string{
	"main_menu", "buy_dns", "buy_panel", "my_subs", "my_panels",
	"wallet", "trial", "support", "education", "faq", "referral",
	"delivery_sub", "delivery_panel", "topup", "receipt", "ticket",
}

func telegramEffectByID(id string) (telegramEffect, bool) {
	for _, e := range telegramEffects {
		if e.ID == id {
			return e, true
		}
	}
	return telegramEffect{}, false
}

// effectIDFor resolves the stored choice for a section: absent =
// default (main menu fire, others none), "off" = none, a catalog
// id = that effect, anything else (stale/foreign data) = none.
func (c *salesShopConfig) effectIDFor(section string) string {
	v, ok := c.MessageEffects[section]
	if !ok {
		if section == "main_menu" {
			return telegramEffectFireID
		}
		return ""
	}
	v = strings.TrimSpace(v)
	if v == "" || v == "off" {
		return ""
	}
	if _, ok := telegramEffectByID(v); ok {
		return v
	}
	return ""
}

// sanitizeMessageEffects drops unknown sections/ids from a stored
// or submitted config so old or foreign data can never break a
// send. "off" is kept (it is how the operator disables the
// main-menu default).
func sanitizeMessageEffects(in map[string]string) map[string]string {
	if len(in) == 0 {
		return in
	}
	known := map[string]bool{}
	for _, s := range effectSections {
		known[s] = true
	}
	out := map[string]string{}
	for k, v := range in {
		v = strings.TrimSpace(v)
		if !known[k] || v == "" {
			continue
		}
		if v == "off" {
			out[k] = "off"
			continue
		}
		if _, ok := telegramEffectByID(v); ok {
			out[k] = v
		}
	}
	return out
}

// --- reactions ---------------------------------------------------------------

type telegramReaction struct {
	Emoji string
	FA    string
	EN    string
	Cat   string
}

// telegramReactions is ReactionTypeEmoji verbatim (Bot API), in
// Telegram's own order, with Persian names for the picker.
var telegramReactions = []telegramReaction{
	{"❤", "قلب", "Heart", "hearts"}, {"👍", "پسندیدن", "Thumbs up", "hands"}, {"👎", "نپسندیدن", "Thumbs down", "hands"},
	{"🔥", "آتش", "Fire", "symbols"}, {"🥰", "عاشق", "Smiling face with hearts", "faces"}, {"👏", "تشویق", "Clapping hands", "hands"},
	{"😁", "خنده", "Grinning face", "faces"}, {"🤔", "فکر کردن", "Thinking face", "faces"}, {"🤯", "انفجار ذهن", "Exploding head", "faces"},
	{"😱", "ترس و جیغ", "Screaming face", "faces"}, {"🤬", "عصبانی", "Swearing face", "faces"}, {"😢", "گریه", "Crying face", "faces"},
	{"🎉", "جشن", "Party popper", "celebration"}, {"🤩", "ستاره‌ای", "Star-struck", "faces"}, {"🤮", "تهوع", "Vomiting face", "faces"},
	{"💩", "مدفوع", "Poop", "funny"}, {"🙏", "دعا و خواهش", "Folded hands", "hands"}, {"👌", "اوکی", "OK hand", "hands"},
	{"🕊", "کبوتر", "Dove", "animals"}, {"🤡", "دلقک", "Clown face", "faces"}, {"🥱", "خمیازه", "Yawning face", "faces"},
	{"🥴", "گیج", "Woozy face", "faces"}, {"😍", "قلب‌چشم", "Heart-eyes", "faces"}, {"🐳", "نهنگ", "Whale", "animals"},
	{"❤‍🔥", "قلب آتشین", "Heart on fire", "hearts"}, {"🌚", "ماه", "New moon face", "symbols"}, {"🌭", "هات‌داگ", "Hot dog", "food"},
	{"💯", "صد امتیاز", "Hundred points", "symbols"}, {"🤣", "خندهٔ غلتان", "Rolling on the floor laughing", "faces"}, {"⚡", "برق", "High voltage", "symbols"},
	{"🍌", "موز", "Banana", "food"}, {"🏆", "جام قهرمانی", "Trophy", "objects"}, {"💔", "قلب شکسته", "Broken heart", "hearts"},
	{"🤨", "ابرو بالا", "Raised eyebrow", "faces"}, {"😐", "خنثی", "Neutral face", "faces"}, {"🍓", "توت‌فرنگی", "Strawberry", "food"},
	{"🍾", "بطری جشن", "Champagne bottle", "celebration"}, {"💋", "بوسه", "Kiss mark", "hearts"}, {"🖕", "انگشت وسط", "Middle finger", "hands"},
	{"😈", "شیطان", "Smiling face with horns", "faces"}, {"😴", "خواب", "Sleepy face", "faces"}, {"😭", "گریهٔ شدید", "Loudly crying face", "faces"},
	{"🤓", "درس‌خوان", "Nerd face", "faces"}, {"👻", "روح", "Ghost", "funny"}, {"👨‍💻", "برنامه‌نویس", "Technologist", "people"},
	{"👀", "چشم‌ها", "Eyes", "symbols"}, {"🎃", "کدو هالووین", "Jack-o-lantern", "celebration"}, {"🙈", "میمون ندیدن", "See-no-evil monkey", "animals"},
	{"😇", "فرشته", "Smiling face with halo", "faces"}, {"😨", "نگران", "Fearful face", "faces"}, {"🤝", "دست دادن", "Handshake", "hands"},
	{"✍", "نوشتن", "Writing hand", "hands"}, {"🤗", "بغل", "Hugging face", "faces"}, {"🫡", "احترام نظامی", "Saluting face", "faces"},
	{"🎅", "بابانوئل", "Santa Claus", "celebration"}, {"🎄", "درخت کریسمس", "Christmas tree", "celebration"}, {"☃", "آدم‌برفی", "Snowman", "celebration"},
	{"💅", "لاک ناخن", "Nail polish", "objects"}, {"🤪", "دیوانه", "Zany face", "faces"}, {"🗿", "مجسمهٔ موآی", "Moai statue", "objects"},
	{"🆒", "کول", "Cool button", "symbols"}, {"💘", "قلب تیرخورده", "Heart with arrow", "hearts"}, {"🙉", "میمون نشنیدن", "Hear-no-evil monkey", "animals"},
	{"🦄", "تک‌شاخ", "Unicorn", "animals"}, {"😘", "بوسه فرستادن", "Blowing a kiss", "faces"}, {"💊", "قرص", "Pill", "objects"},
	{"🙊", "میمون نگفتن", "Speak-no-evil monkey", "animals"}, {"😎", "عینک آفتابی", "Sunglasses face", "faces"}, {"👾", "هیولای بازی", "Alien monster", "funny"},
	{"🤷‍♂", "مرد شانه‌بالا", "Shrugging man", "people"}, {"🤷", "شانه بالا انداختن", "Shrugging person", "people"},
	{"🤷‍♀", "زن شانه‌بالا", "Shrugging woman", "people"}, {"😡", "خشمگین", "Enraged face", "faces"},
}

var allowedReactions = func() map[string]bool {
	m := map[string]bool{}
	for _, r := range telegramReactions {
		m[r.Emoji] = true
	}
	return m
}()

// normalizeReactionEmoji maps a stored/picked value to the exact
// ReactionTypeEmoji spelling (❤️ with variation selector, skin
// tones) or "" when Telegram would refuse it.
func normalizeReactionEmoji(v string) string {
	v = strings.TrimSpace(v)
	if allowedReactions[v] {
		return v
	}
	// Strip variation selectors and skin-tone modifiers, then retry.
	var b strings.Builder
	for _, r := range v {
		if r == '\uFE0F' || (r >= '\U0001F3FB' && r <= '\U0001F3FF') {
			continue
		}
		b.WriteRune(r)
	}
	if s := b.String(); allowedReactions[s] {
		return s
	}
	return ""
}

func sanitizeReactions(in map[string]string) map[string]string {
	if len(in) == 0 {
		return in
	}
	known := map[string]bool{}
	for _, sec := range reactionSectionLabels {
		known[sec.Key] = true
	}
	out := map[string]string{}
	for k, v := range in {
		if !known[k] {
			continue
		}
		if e := normalizeReactionEmoji(v); e != "" {
			out[k] = e
		}
	}
	return out
}

// reactionSectionForCommand maps an incoming text command to its
// reaction section (round 18, Go6): start/buy/mysubs/wallet/
// support were pickable in the panel but never fired — only
// "message" did. A specific section wins over the generic
// "message" reaction for that message.
func reactionSectionForCommand(command string) string {
	switch command {
	case "/start", "/menu":
		return "start"
	case "/buy":
		return "buy"
	case "/mysubs", "/status", "/myorders":
		return "mysubs"
	case "/wallet":
		return "wallet"
	case "/support", "/tickets":
		return "support"
	}
	return "message"
}

// reactionSectionForCallback maps an inline-button press to its
// reaction section, or "" for buttons with no section (admin,
// language, navigation chrome). The reaction lands on the menu
// message the button belongs to.
func reactionSectionForCallback(data string) string {
	switch {
	case data == "menu:main" || data == "rules:accept" || strings.HasPrefix(data, "lang:"):
		return "start"
	case data == "menu:buy" || data == "menu:renew" || data == "menu:renewprofiles" ||
		strings.HasPrefix(data, "profile:") || strings.HasPrefix(data, "rprofile:") ||
		strings.HasPrefix(data, "plan:") || strings.HasPrefix(data, "renewplan:") ||
		strings.HasPrefix(data, "pay:") || strings.HasPrefix(data, "paymethod:") ||
		strings.HasPrefix(data, "confirm:") || data == "confirm":
		return "buy"
	case data == "menu:subs" || data == "menu:orders" || data == "menu:mypanels":
		return "mysubs"
	case data == "menu:wallet" || strings.HasPrefix(data, "wallet:") ||
		strings.HasPrefix(data, "topup:"):
		return "wallet"
	case data == "menu:support" || data == "menu:tickets" ||
		strings.HasPrefix(data, "ticket:"):
		return "support"
	}
	return ""
}

// markEffect arms the next fresh sendMessage with the section's
// configured effect. Edits cannot carry an effect (Telegram has no
// message_effect_id on editMessageText), so presentHTML clears the
// arm when it edits in place instead of sending.
func (rt *salesBotRuntime) markEffect(section string) {
	rt.nextEffectSection = section
}

// effectSectionLabels: key → [en, fa] for pickers.
var effectSectionLabels = map[string][2]string{
	"main_menu":      {"Main menu", "منوی اصلی"},
	"buy_dns":        {"Buy DNS subscription", "خرید اشتراک"},
	"buy_panel":      {"Buy panel", "خرید پنل"},
	"my_subs":        {"My subscriptions", "اشتراک‌های من"},
	"my_panels":      {"My panels", "پنل‌های من"},
	"wallet":         {"Wallet", "کیف پول"},
	"trial":          {"Trial service", "سرویس تست"},
	"support":        {"Support", "پشتیبانی"},
	"education":      {"How to use", "آموزش استفاده"},
	"faq":            {"FAQ", "سوالات متداول"},
	"referral":       {"Referral", "زیرمجموعه‌گیری"},
	"delivery_sub":   {"Subscription delivery", "تحویل اشتراک"},
	"delivery_panel": {"Panel delivery", "تحویل پنل"},
	"topup":          {"Wallet top-up", "شارژ کیف پول"},
	"receipt":        {"Receipt", "رسید پرداخت"},
	"ticket":         {"Ticket", "تیکت"},
}

var reactionSectionLabels = []struct {
	Key, EN, FA string
}{
	{"start", "Start", "شروع"},
	{"buy", "Buy", "خرید"},
	{"mysubs", "My subscriptions", "اشتراک‌های من"},
	{"wallet", "Wallet", "کیف پول"},
	{"support", "Support", "پشتیبانی"},
	{"message", "Any message", "هر پیام"},
}

var effectCategoryLabelsEN = map[string]string{
	"faces": "Faces", "hands": "Hands", "hearts": "Hearts",
	"celebration": "Celebration", "animals": "Animals", "food": "Food",
	"objects": "Objects", "symbols": "Symbols", "people": "People",
	"funny": "Funny",
}

var effectCategoryLabels = map[string]string{
	"faces": "چهره‌ها", "hands": "دست‌ها", "hearts": "قلب‌ها",
	"celebration": "جشن", "animals": "حیوانات", "food": "خوراکی",
	"objects": "اشیاء", "symbols": "نمادها", "people": "آدم‌ها",
	"funny": "بامزه",
}

// telegramCatalogJSON renders the effect/reaction catalogues for
// the reseller portal picker. Panel-only sections are excluded for
// resellers (their bot has no panel section).
func telegramCatalogJSON(reseller bool) string {
	type item struct {
		Emoji string `json:"emoji"`
		ID    string `json:"id,omitempty"`
		FA    string `json:"fa"`
		EN    string `json:"en"`
		Cat   string `json:"cat"`
		Free  bool   `json:"free,omitempty"`
	}
	type section struct {
		Key string `json:"key"`
		EN  string `json:"en"`
		FA  string `json:"fa"`
	}
	effects := make([]item, 0, len(telegramEffects))
	for _, e := range telegramEffects {
		effects = append(effects, item{e.Emoji, e.ID, e.FA, e.EN, e.Cat, e.Free})
	}
	reactions := make([]item, 0, len(telegramReactions))
	for _, r := range telegramReactions {
		reactions = append(reactions, item{Emoji: r.Emoji, FA: r.FA, EN: r.EN, Cat: r.Cat})
	}
	sections := []section{}
	for _, k := range effectSections {
		if reseller && (k == "buy_panel" || k == "my_panels" || k == "delivery_panel") {
			continue
		}
		l := effectSectionLabels[k]
		sections = append(sections, section{k, l[0], l[1]})
	}
	rsections := []section{}
	for _, s := range reactionSectionLabels {
		rsections = append(rsections, section{s.Key, s.EN, s.FA})
	}
	b, _ := json.Marshal(map[string]any{
		"effects": effects, "reactions": reactions,
		"sections": sections, "reaction_sections": rsections,
		"categories": effectCategoryLabels, "categories_en": effectCategoryLabelsEN,
	})
	return strings.ReplaceAll(string(b), "</", "<\\/")
}
