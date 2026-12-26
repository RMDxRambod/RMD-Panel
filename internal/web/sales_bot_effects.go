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
	Cat   string
	Free  bool
}

var telegramEffects = []telegramEffect{
	{"🔥", "5104841245755180586", "آتش", "symbols", true},
	{"👍", "5107584321108051014", "پسندیدن", "hands", true},
	{"👎", "5104858069142078462", "نپسندیدن", "hands", true},
	{"❤", "5159385139981059251", "قلب", "hearts", true},
	{"🎉", "5046509860389126442", "جشن", "celebration", true},
	{"💩", "5046589136895476101", "مدفوع", "funny", true},
	{"🥰", "5170169077011841524", "عاشق", "faces", false},
	{"👏", "5170166362592510656", "تشویق", "hands", false},
	{"😁", "5048771083361059460", "خنده", "faces", false},
	{"🤔", "5170257231215591956", "فکر کردن", "faces", false},
	{"🤯", "5158936234294248618", "انفجار ذهن", "faces", false},
	{"😱", "4967494041374556629", "ترس و جیغ", "faces", false},
	{"🤬", "5170149264327704981", "عصبانی", "faces", false},
	{"😢", "5046551865169281494", "گریه", "faces", false},
	{"🤩", "5161554034041029689", "ستاره‌ای", "faces", false},
	{"🤮", "5125503964049048317", "تهوع", "faces", false},
	{"🙏", "5066712811023894584", "دعا و خواهش", "hands", false},
	{"👌", "5066947642655769508", "اوکی", "hands", false},
	{"🕊", "5095856784057303751", "کبوتر", "animals", false},
	{"🤡", "4988252812317033130", "دلقک", "faces", false},
	{"🥱", "4988134357119009237", "خمیازه", "faces", false},
	{"🥴", "4927250902185673331", "گیج", "faces", false},
	{"😍", "5066779159678682060", "قلب‌چشم", "faces", false},
	{"🐳", "5075655057488217321", "نهنگ", "animals", false},
	{"❤‍🔥", "5066576334143095943", "قلب آتشین", "hearts", false},
	{"🌚", "4961155507164283482", "ماه", "symbols", false},
	{"🌭", "4961017943656759969", "هات‌داگ", "food", false},
	{"💯", "4962976753686414048", "صد امتیاز", "symbols", false},
	{"🤣", "5066993302453093673", "خندهٔ غلتان", "faces", false},
	{"⚡", "5123236135417415011", "برق", "symbols", false},
	{"🍌", "5123233223429587601", "موز", "food", false},
	{"🏆", "5123046001510188023", "جام قهرمانی", "objects", false},
	{"💔", "5123265598893064880", "قلب شکسته", "hearts", false},
	{"🤨", "5122846324185629167", "ابرو بالا", "faces", false},
	{"😐", "5066978240002786236", "خنثی", "faces", false},
	{"🍓", "4961016393173566021", "توت‌فرنگی", "food", false},
	{"🍾", "4961122255527478034", "بطری جشن", "celebration", false},
	{"💋", "4963232093787128618", "بوسه", "hearts", false},
	{"🖕", "4961092903720977544", "انگشت وسط", "hands", false},
	{"😈", "4960944078809203417", "شیطان", "faces", false},
	{"😴", "5109477370893435421", "خواب", "faces", false},
	{"😭", "5069111056337470630", "گریهٔ شدید", "faces", false},
	{"🤓", "5107633812016202563", "درس‌خوان", "faces", false},
	{"👻", "5107144215809229474", "روح", "funny", false},
	{"👨‍💻", "5107153978269893301", "برنامه‌نویس", "people", false},
	{"👀", "5107400329004058326", "چشم‌ها", "symbols", false},
	{"🎃", "5107491876231971605", "کدو هالووین", "celebration", false},
	{"🙈", "4913625371842183765", "میمون ندیدن", "animals", false},
	{"😇", "4913435779100836551", "فرشته", "faces", false},
	{"😨", "4913510691920413388", "نگران", "faces", false},
	{"🤝", "4916165059018752691", "دست دادن", "hands", false},
	{"✍", "4913460264709391187", "نوشتن", "hands", false},
	{"🤗", "4913445953878360935", "بغل", "faces", false},
	{"🫡", "4913930782671635058", "احترام نظامی", "faces", false},
	{"🎅", "4990285736302346915", "بابانوئل", "celebration", false},
	{"🎄", "5066610182780355771", "درخت کریسمس", "celebration", false},
	{"☃", "4989997728680380153", "آدم‌برفی", "celebration", false},
	{"💅", "5003596415478268711", "لاک ناخن", "objects", false},
	{"🤪", "5006239241999483552", "دیوانه", "faces", false},
	{"🗿", "5006084210859967333", "مجسمهٔ موآی", "objects", false},
	{"🆒", "5006150512270115734", "کول", "symbols", false},
	{"💘", "5089139004234793667", "قلب تیرخورده", "hearts", false},
	{"🙉", "5089358816366035753", "میمون نشنیدن", "animals", false},
	{"🦄", "5089416218603946547", "تک‌شاخ", "animals", false},
	{"😘", "5159305906424382943", "بوسه فرستادن", "faces", false},
	{"💊", "5089598484131087029", "قرص", "objects", false},
	{"🙊", "5089447945527362129", "میمون نگفتن", "animals", false},
	{"😎", "4925230459375322151", "عینک آفتابی", "faces", false},
	{"👾", "4927184970142712981", "هیولای بازی", "funny", false},
	{"🤷", "5068838802655544199", "شانه بالا انداختن", "people", false},
	{"🤷‍♂", "5069188799540495289", "مرد شانه‌بالا", "people", false},
	{"🤷‍♀", "5066849184825475891", "زن شانه‌بالا", "people", false},
	{"😡", "4925068178331010095", "خشمگین", "faces", false},
	{"😂", "5127791914602463817", "اشک خنده", "faces", false},
	{"☝", "5071394291016795490", "اشاره به بالا", "hands", false},
	{"✅", "5087137729863484424", "تیک تأیید", "symbols", false},
	{"✌", "5067074180982244082", "پیروزی", "hands", false},
	{"✨", "5089460564141278042", "درخشش", "symbols", false},
	{"❄", "5066795381770158548", "برف", "symbols", false},
	{"🎂", "5134366251107222485", "کیک تولد", "celebration", false},
	{"🎆", "5044101728060834560", "آتش‌بازی", "celebration", false},
	{"🎈", "5046284769743077765", "بادکنک", "celebration", false},
	{"🎊", "5041819580008236993", "کنفتی", "celebration", false},
	{"🏴‍☠", "5089131707085358138", "پرچم دزد دریایی", "symbols", false},
	{"🐾", "5091878604959122376", "رد پنجه", "animals", false},
	{"👅", "5071259338849387492", "زبان", "funny", false},
	{"👋", "5089234812070265877", "دست تکان دادن", "hands", false},
	{"👑", "5089422278802801345", "تاج", "objects", false},
	{"👮‍♂", "5026104105693611449", "پلیس", "people", false},
	{"💃", "5026437541184668623", "رقص زن", "people", false},
	{"💎", "4965608262968804599", "الماس", "objects", false},
	{"💐", "5026421185949205937", "دسته‌گل", "objects", false},
	{"💥", "5121096477199827757", "انفجار", "symbols", false},
	{"💸", "5125520873335292348", "پول پرنده", "objects", false},
	{"🔝", "5089434807222403861", "بالا", "symbols", false},
	{"🔞", "5089216884876772391", "بالای ۱۸ سال", "symbols", false},
	{"🕺", "5026494110198924646", "رقص مرد", "people", false},
	{"🖖", "5091606991227323336", "سلام ولکان", "hands", false},
	{"😊", "4965357582907606094", "لبخند", "faces", false},
	{"😫", "5089524022283076814", "خسته", "faces", false},
	{"😵‍💫", "5089594618660520655", "سرگیجه", "faces", false},
	{"🤌", "5041854420782941263", "انگشت ایتالیایی", "hands", false},
	{"🤍", "5055413967543861653", "قلب سفید", "hearts", false},
	{"🤎", "5055664432856695007", "قلب قهوه‌ای", "hearts", false},
	{"🤑", "5026331292283700185", "پول‌دوست", "faces", false},
	{"🤒", "5071299733016806207", "بیمار", "faces", false},
	{"🤕", "5086991627960976320", "زخمی", "faces", false},
	{"🤘", "5071309894909428639", "شاخ راک", "hands", false},
	{"🤥", "5066635132245378011", "دروغگو", "faces", false},
	{"🤦‍♂", "5091342528616072685", "دست‌به‌صورت", "people", false},
	{"🤭", "5120906893048415743", "خندهٔ پنهان", "faces", false},
	{"🥳", "5089343350188802996", "جشن گرفتن", "faces", false},
	{"🥵", "5120948558526153760", "داغ", "faces", false},
	{"🥶", "5026486074315113392", "یخ‌زده", "faces", false},
	{"🪩", "5136788470928245857", "توپ دیسکو", "celebration", false},
	{"🫠", "5068809425079239498", "ذوب‌شده", "faces", false},
	{"🫦", "5091663800759747631", "گاز گرفتن لب", "funny", false},
	{"🫨", "5089613774214660825", "لرزان", "faces", false},
	{"🫵", "5026435775953109827", "اشاره به تو", "hands", false},
	{"🫶", "4967721189309940952", "قلب دستی", "hearts", false},
	{"🍑", "5089178556588622814", "هلو", "food", false},
	{"🍆", "5091705285848859672", "بادمجان", "food", false},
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
	Cat   string
}

// telegramReactions is ReactionTypeEmoji verbatim (Bot API), in
// Telegram's own order, with Persian names for the picker.
var telegramReactions = []telegramReaction{
	{"❤", "قلب", "hearts"}, {"👍", "پسندیدن", "hands"}, {"👎", "نپسندیدن", "hands"},
	{"🔥", "آتش", "symbols"}, {"🥰", "عاشق", "faces"}, {"👏", "تشویق", "hands"},
	{"😁", "خنده", "faces"}, {"🤔", "فکر کردن", "faces"}, {"🤯", "انفجار ذهن", "faces"},
	{"😱", "ترس و جیغ", "faces"}, {"🤬", "عصبانی", "faces"}, {"😢", "گریه", "faces"},
	{"🎉", "جشن", "celebration"}, {"🤩", "ستاره‌ای", "faces"}, {"🤮", "تهوع", "faces"},
	{"💩", "مدفوع", "funny"}, {"🙏", "دعا و خواهش", "hands"}, {"👌", "اوکی", "hands"},
	{"🕊", "کبوتر", "animals"}, {"🤡", "دلقک", "faces"}, {"🥱", "خمیازه", "faces"},
	{"🥴", "گیج", "faces"}, {"😍", "قلب‌چشم", "faces"}, {"🐳", "نهنگ", "animals"},
	{"❤‍🔥", "قلب آتشین", "hearts"}, {"🌚", "ماه", "symbols"}, {"🌭", "هات‌داگ", "food"},
	{"💯", "صد امتیاز", "symbols"}, {"🤣", "خندهٔ غلتان", "faces"}, {"⚡", "برق", "symbols"},
	{"🍌", "موز", "food"}, {"🏆", "جام قهرمانی", "objects"}, {"💔", "قلب شکسته", "hearts"},
	{"🤨", "ابرو بالا", "faces"}, {"😐", "خنثی", "faces"}, {"🍓", "توت‌فرنگی", "food"},
	{"🍾", "بطری جشن", "celebration"}, {"💋", "بوسه", "hearts"}, {"🖕", "انگشت وسط", "hands"},
	{"😈", "شیطان", "faces"}, {"😴", "خواب", "faces"}, {"😭", "گریهٔ شدید", "faces"},
	{"🤓", "درس‌خوان", "faces"}, {"👻", "روح", "funny"}, {"👨‍💻", "برنامه‌نویس", "people"},
	{"👀", "چشم‌ها", "symbols"}, {"🎃", "کدو هالووین", "celebration"}, {"🙈", "میمون ندیدن", "animals"},
	{"😇", "فرشته", "faces"}, {"😨", "نگران", "faces"}, {"🤝", "دست دادن", "hands"},
	{"✍", "نوشتن", "hands"}, {"🤗", "بغل", "faces"}, {"🫡", "احترام نظامی", "faces"},
	{"🎅", "بابانوئل", "celebration"}, {"🎄", "درخت کریسمس", "celebration"}, {"☃", "آدم‌برفی", "celebration"},
	{"💅", "لاک ناخن", "objects"}, {"🤪", "دیوانه", "faces"}, {"🗿", "مجسمهٔ موآی", "objects"},
	{"🆒", "کول", "symbols"}, {"💘", "قلب تیرخورده", "hearts"}, {"🙉", "میمون نشنیدن", "animals"},
	{"🦄", "تک‌شاخ", "animals"}, {"😘", "بوسه فرستادن", "faces"}, {"💊", "قرص", "objects"},
	{"🙊", "میمون نگفتن", "animals"}, {"😎", "عینک آفتابی", "faces"}, {"👾", "هیولای بازی", "funny"},
	{"🤷‍♂", "مرد شانه‌بالا", "people"}, {"🤷", "شانه بالا انداختن", "people"},
	{"🤷‍♀", "زن شانه‌بالا", "people"}, {"😡", "خشمگین", "faces"},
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
	out := map[string]string{}
	for k, v := range in {
		if e := normalizeReactionEmoji(v); e != "" {
			out[k] = e
		}
	}
	return out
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
		effects = append(effects, item{e.Emoji, e.ID, e.FA, e.Cat, e.Free})
	}
	reactions := make([]item, 0, len(telegramReactions))
	for _, r := range telegramReactions {
		reactions = append(reactions, item{Emoji: r.Emoji, FA: r.FA, Cat: r.Cat})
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
		"categories": effectCategoryLabels,
	})
	return strings.ReplaceAll(string(b), "</", "<\\/")
}
