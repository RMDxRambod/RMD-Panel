# RMD PANEL v1.2.38

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.2.38

- **نود و DNS ساده**: دورزدن سقف ترافیک با رله‌های موازی بسته شد و مصرف گزارش‌نشده دیگر از سقف رد نمی‌شود؛ آدرس sinkhole در بخش Additional پاسخ‌های SRV/CNAME حذف می‌شود و پاسخ مشکوک کش نمی‌شود؛ موتور داخلی پنل سرور هم مثل نود نام‌های vetoشده و forced-direct و blockشده را از راه زنجیرهٔ CNAME رله نمی‌کند و پورت‌های TCP پلی‌استیشن 3478 و 3479 و 3480 و 8080 را bind می‌کند؛ در آی‌پی مشترک CGNAT وقتی پروکسی فقط از زنجیرهٔ CNAME مشخص می‌شود مستأجر درست انتخاب می‌شود.
- **پنل هاست**: گیت مرحله‌های تایپ‌دار ربات برای پیشنهاد ترافیک تازه، هر چهار فیلد Pay as you go و نرخ ماهانه بسته شد و ادمین اضافه بعد از تنزل دیگر محصول دستی نمی‌سازد و قیمت Pay as you go را عوض نمی‌کند؛ تمدید پولی اشتراک دیگر تعلیق اپراتور را برنمی‌دارد؛ نرخ «قیمت هر کاربر در ماه» برای محصول دستی هم‌سطح پنل سرور آمد (فرم وب، ویزارد ربات، API، مینی‌اپ و بکاپ) و محصول‌های قدیمی قیمت ثابت دست‌نخورده ماندند.
- **پنل سرور، ربات و مینی‌اپ**: دورزدن قفل ورود با درخواست‌های موازی بسته شد و در هر دستهٔ موازی دقیقاً ۳ حدس ممکن است؛ نشت برند مستر در پورتال خریدار نماینده با توکن نامعتبر یا اشتراک منقضی بسته شد؛ شناسهٔ منفی تلگرام در کیف پول عمومی رد می‌شود و تصمیم ناموفق سفارش دیگر موفقیت دروغین نمی‌دهد.
- دستور نصب نود همان قبلی است و عوض نشده؛ پنل را آپدیت کنید و نود را از داخل پنل به‌روز کنید. خانهٔ دوم DNS همیشه خالی می‌ماند.

v1.2.38: on the node, parallel relays can no longer bypass the tenant traffic cap because unreported bytes are aggregated before flush and sever, sinkhole addresses are stripped from SRV/CNAME Additional sections and suspect-origin answers are not cached, the server panel's built-in engine now applies the same CNAME-chain veto as the node agent and binds the PlayStation TCP ports 3478, 3479, 3480 and 8080, and on a shared CGNAT address the correct tenant is chosen when proxying is only decided by the CNAME chain. On the host panel, the bot typed-step gate now covers the new-traffic offer, all four Pay-as-you-go fields and the monthly rate, so a demoted extra admin can no longer create manual products or change Pay-as-you-go prices, a paid renewal no longer lifts an operator suspension, and per-product monthly per-user pricing reached parity with the server panel across the web form, bot wizard, REST, mini-app and backup while legacy fixed-price products stay untouched. On the server panel, parallel login attempts can no longer bypass the lockout (exactly three guesses per parallel batch), master-brand leakage in the reseller buyer portal with an invalid token or expired subscription is closed, negative Telegram IDs are rejected in the public wallet, and a failed order decision returns an honest 409 instead of false success. The node install command is unchanged and the second DNS box always stays empty.

# RMD PANEL v1.2.37

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.2.37

- **نود و DNS ساده**: نود دیگر CIDR خیلی پهن ثبت‌شده را قبول نمی‌کند تا با `0.0.0.0/0` به DNS و رلهٔ عمومی تبدیل نشود؛ سقف ترافیک مستأجر برای ترافیک ناشناس هم اعمال می‌شود؛ هر درخواست به آپ‌استریم شناسهٔ تصادفی مستقل می‌گیرد تا پاسخ جعلی کش را مسموم نکند؛ رله از راه زنجیرهٔ CNAME نام blockشده را دیگر قبول نمی‌کند؛ تغییر فقط مستأجر پیش‌فرض هم روی نود اعمال می‌شود؛ سیل درخواست ناشناس دیگر بودجهٔ مشترک‌های ثبت‌شده را خالی نمی‌کند؛ اتصال TCP DNS سقف هر منبع گرفت و dial دوباره روی همان آدرس مرده ورود بازی را بی‌دلیل دو برابر معطل نمی‌کند.
- **پنل هاست**: سفارش درگاهی `awaiting_payment` داخل مهلت دیگر پول نمی‌گیرد و بی‌تحویل نمی‌ماند؛ توکن اشتراک مستر روی دامنهٔ مشترک نماینده‌ها از API و ثبت IP و تست DNS هم دیگر کار نمی‌کند و برند و دادهٔ مستر لو نمی‌رود؛ صفحهٔ نتیجهٔ پرداخت درگاه دیگر خراب یا بریده برنمی‌گردد؛ برداشتن قفل تم از فرم تخصیص تم واقعاً کار می‌کند و سقف تعداد دستگاه در ویرایش API مثل ساخت حداکثر ۱۶ شد.
- **پنل سرور، ربات و مینی‌اپ**: سفارش پرداخت‌شده دیگر لینک پرداخت دوم نمی‌سازد و پرداخت دوم تأییدشده روی سفارش تأییدشده خودکار به کیف پول خریدار برمی‌گردد؛ ارسال مجدد رسید دیگر توقف فروش را دور نمی‌زند؛ شارژ همگانی شکست شارژ هر کاربر را صادقانه نشان می‌دهد و اجرای دوباره فقط همان‌ها را تلاش می‌کند؛ تمدید خودکار بعد از ری‌استارت وسط کار آن چرخه را از دست نمی‌دهد.
- دستور نصب نود همان قبلی است و عوض نشده؛ پنل را آپدیت کنید و نود را از داخل پنل به‌روز کنید. خانهٔ دوم DNS همیشه خالی می‌ماند.

v1.2.37: on the node, an over-wide registered CIDR such as 0.0.0.0/0 can no longer turn the node into a public DNS resolver and relay, tenant traffic caps now also bind anonymous allow-all traffic, every upstream attempt carries an independent random query ID so a forged reply cannot poison the tenant cache, the relay no longer admits a blocked name through a CNAME chain, a default-tenant-only change is applied instead of being treated as a duplicate snapshot, unknown-source floods no longer drain the registered subscribers' rate budget, TCP DNS gained a per-source connection cap, and a dead destination is no longer dialed twice on the same addresses, halving the stall on game entry. On the host panel, an in-lifetime awaiting_payment gateway order can no longer take money and never deliver, a master subscription token no longer works through the API, IP registration or DNS test on the shared reseller domain, the gateway result page is no longer broken or truncated, unlocking a reseller theme from the assignment form really works, and the API device cap on edit matches create at 16. On the server panel, a paid order no longer mints a second payment link and a second verified payment on an approved order is refunded to the buyer's wallet automatically, receipt resend can no longer bypass a sales pause, bulk charging reports per-user failures honestly and a retry only redoes those users, and auto-renew survives a crash between claim and order creation. The node install command is unchanged and the second DNS box always stays empty.

# RMD PANEL v1.2.36

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.2.36

- **نود و DNS ساده**: پاسخ خراب یا جعلی دیگر جواب DNS حساب نمی‌شود و کش نمی‌شود؛ آی‌پی‌های fake و غیرقابل‌مسیریابی دیگر برندهٔ پاسخ نمی‌شوند و کنسول به مقصد مرده نمی‌رود؛ رله فقط آدرس‌هایی را dial می‌کند که واقعاً مال همان نام درخواستی‌اند؛ رفرش ناموفق کش دیگر با هر درخواست موج تازه به آپ‌استریم نمی‌سازد؛ چت XMPP و هاست تکراری با حروف بزرگ و کوچک درست خوانده می‌شوند؛ هویت کاربر از هدر فوروارد خراب دیگر به انتخاب خود کاربر درنمی‌آید و گارد خود رله همهٔ آدرس‌های خود نود را می‌شناسد تا حلقه نسازد.
- **پنل هاست**: تخفیف محصول پنل Pay as you go دیگر پنل صفر یا زیر حداقل موجودی تحویل نمی‌دهد و کد تخفیف در آن حالت مصرف نمی‌شود؛ ادامهٔ پرداخت مینی‌اپ بعد از مهلت سفارش لینک تازه نمی‌سازد و سفارش‌های کهنه واقعاً منقضی می‌شوند؛ تم واردشدهٔ خود نماینده زیر لیست مجاز مدیر هم فعال و نمایش داده می‌شود.
- **پنل سرور، ربات و مینی‌اپ**: ساخت محصول ماهانه داخل چت ادمین بات آمد؛ یک جواب نامعتبر وسط فلوهای چندمرحله‌ای ادمین دیگر مراحل قبلی را پاک نمی‌کند؛ خطای ذخیره در اکشن‌های ادمین فروشگاه دیگر موفقیت دروغین نمی‌دهد و همه‌چیز برمی‌گردد؛ فیلدهای پلن در API عمومی روی ساخت و جایگزینی هم اعمال می‌شوند و دیگر پلن مادام‌العمر نامحدود بی‌صدا ساخته نمی‌شود؛ بررسی کد تخفیف محصول پنل در مینی‌اپ وقتی فروش پنل خاموش است قیمت نمی‌دهد.
- دستور نصب نود همان قبلی است و عوض نشده؛ پنل را آپدیت کنید و نود را از داخل پنل به‌روز کنید. خانهٔ دوم DNS همیشه خالی می‌ماند.

v1.2.36: on the node, malformed or forged replies are no longer accepted or cached as DNS answers, fake-IP and other non-routable addresses no longer win the upstream race and send consoles to a blackhole, the relay only dials addresses that actually belong to the requested name, a failing cache refresh backs off instead of storming upstreams, XMPP chat targets and case-differing duplicate Host headers parse correctly, client identity can no longer be chosen through a malformed forwarded-for tail, and the relay self-guard knows every address of the node itself so it cannot loop into its own listener. On the host panel, discounts can no longer deliver a zero or below-minimum Pay-as-you-go panel and the coupon is not consumed in that case, mini-app continue-payment no longer mints a fresh link after the order lifetime and stale orders really expire, and a reseller's own imported theme activates and renders under a manager allowlist. On the server panel, monthly panel products can now be created inside the bot admin chat, one invalid answer no longer wipes earlier steps of multi-step admin flows, save failures in shop admin actions roll back instead of reporting false success, plan write aliases apply on public-API create and replace instead of silently making a lifetime unlimited plan, and mini-app panel coupon checks no longer quote prices while panel sales are off. The node install command is unchanged and the second DNS box always stays empty.

# RMD PANEL v1.2.35

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.2.35

- **آپدیت پنل هاست**: آپدیت داخلی دیگر بی‌صدا در آماده‌سازی و دانلود گیر نمی‌کند؛ چک، انتظار و دانلود یک سقف زمانی مشترک دارند و پیشرفت واقعی نشان داده می‌شود. اگر دانلود شکست بخورد، آماده‌سازی کش خودش با فاصله دوباره تلاش می‌کند و نصب خودکار دیگر بقیهٔ کارهای دوره‌ای را نمی‌بندد. اگر وسط آپدیت worker بمیرد، نتیجهٔ ناموفق ثبت می‌شود و بنر بی‌صدا ناپدید نمی‌شود.
- **پنل سرور، ربات و مینی‌اپ**: محصول پنل دستی و Pay as you go در API عمومی دیده و ویرایش می‌شود و ویرایش جزئی بقیهٔ فیلدها را صفر نمی‌کند. محصول ماهانه با قیمت به‌ازای کاربر در ماه و پایان با ماه تقویمی آمد. تخفیف دیگر پنل Pay as you go صفر یا زیر حداقل موجودی تحویل نمی‌دهد. خرید پنل در مینی‌اپ کد تخفیف و مبلغ واقعی بعد از تخفیف دارد. کمپین زمان شروع و سقف عنوان گرفت، سقف کد تخفیف و قرارداد تعداد استفاده یکدست شد، تست رایگان پنل قابل خاموش‌کردن شد، خطای ذخیره در تمدید خودکار موفقیت دروغین نمی‌دهد، ادامهٔ پرداخت سقف عمر دارد، حذف همهٔ درگاه‌های نماینده تنظیمات قدیمی را برنمی‌گرداند و تم خود نماینده دکمهٔ فعال‌سازی دارد.
- **بازی و نود**: دانلود حجیم PlayStation همچنان پیش‌فرض مستقیم است تا سرعت سقوط نکند و فقط با opt-in صریح جدا از راه رله می‌رود؛ پروفایل و آپلود همچنان پروکسی‌اند. راهنما صریح می‌گوید DNS نمی‌تواند NAT را باز کند یا محدودیت مسیر UDP بازی را دور بزند و بعد از ثبت IP تا یک دقیقه صبر لازم است. IP مشترک بین چند مستأجر دیگر بی‌صدا به اولی نمی‌رسد و در لاگ نود هشدار می‌خورد.
- دستور نصب نود همان قبلی است و عوض نشده؛ پنل را آپدیت کنید و نود را از داخل پنل به‌روز کنید. خانهٔ دوم DNS همیشه خالی می‌ماند.

v1.2.35: host panel update no longer stalls silently in prepare/download — check, mutex wait and download share one deadline with real progress, cache preparation retries with backoff after a failed download, auto-update runs on its own thread, and a dead worker leaves a recorded failure instead of a vanishing banner. On the server panel, manual and Pay-as-you-go panel products are visible and editable through the public API with true partial PATCH, monthly panel products with per-user monthly price and calendar-month term ends arrived, discounts can no longer deliver a zero or below-minimum Pay-as-you-go panel, mini-app panel purchase gained a coupon field and real discounted due, campaigns gained a start time and title cap, coupon caps and max-uses contract are unified, the free panel trial can be disabled, auto-renew save failures no longer report false success, continue-payment has a lifetime cap, deleting all reseller gateways no longer resurrects old settings, and a reseller's own theme has an activate button. PlayStation bulk downloads stay direct by default so speed does not collapse and only relay with an explicit separate opt-in, while profile and upload stay proxied; the guide now says plainly that DNS cannot open NAT or bypass game UDP-path limits and that IP registration can take up to a minute to reach the node; a shared IP across tenants now warns in the node log instead of silently serving the first tenant. The node install command is unchanged and the second DNS box always stays empty.

# RMD PANEL v1.2.34

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.2.34

- **پنل هاست**: صفحهٔ نودها هنگام نصب مجدد خودش تازه می‌شود و گزارش پایانی نصب مجدد و بنچمارک دیگر با زمان قدیمی ثبت نمی‌شود. نتیجهٔ بررسی DNS ساده پایدار شد و هدف پروب همان DNS اصلی تحویلی به کاربر است. حالت صورت‌حساب پلن دستی در API حفظ می‌شود، فیلد DNS دوم از راهنما حذف شد (خانهٔ دوم همیشه خالی است)، مسیر سفارش‌های ادمین از ماتریس نقش‌ها بیرون رفت و پیام آپدیت دوزبانه شد. تست اشتراک دیگر پاسخ REFUSED را «دیده‌شده» حساب نمی‌کند.
- **پنل سرور و نود**: وضعیت DNS ساده دیگر به نقش operator لو نمی‌رود و تنظیمات LDAP در مسیر کانفیگ برای غیرادمین خنثی می‌شود. وضعیت تأییدشده در نتیجهٔ نامشخص پروب نگه داشته می‌شود و رابط کاربری هنگام دستور آپدیت نود هر سه ثانیه تازه می‌شود تا پیشرفت گیرکرده دیده نشود. رلهٔ مستأجر بازساخته با دسترسی و شمارش تازه کار می‌کند، پاسخ خطای EDE بدون برند است، آی‌پی مقید به شکل استاندارد درمی‌آید، کش منفی اجماع درست شد و خلاصهٔ آخرین کوئری ساده برای هر حساب جدا نگه داشته می‌شود.
- دستور نصب نود همان قبلی است و عوض نشده؛ پنل را آپدیت کنید و نود را از داخل پنل به‌روز کنید.

v1.2.34: on the host panel, the nodes page now refreshes itself during a reinstall and the final reinstall/benchmark report is no longer recorded with a stale timestamp; the Plain DNS verdict is stable and the probe targets the delivered Primary DNS; a manual plan keeps its billing_mode through the API, the Secondary DNS field is gone from the guide (the second box always stays empty), /admin/orders left the role matrix, the update message is bilingual, and the subscription test no longer counts a REFUSED answer as seen. On the server panel and node, PlainDNSStatus no longer leaks to the operator role, LDAP settings are neutralized in /api/config for non-admins, a verified state survives an inconclusive probe, the UI polls every three seconds while an update directive is active, a rebuilt tenant relay uses fresh access/meter state, EDE errors carry no brand, bound_ip is canonicalized, the consensus negative cache is fixed, and the per-account last plain-query summary is kept separately. The node install command is unchanged.

# RMD PANEL v1.2.33

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.2.33

- **بازی و DNS ساده**: ثبت IP از پورتال خود نود دیگر بی‌صدا برنمی‌گردد؛ اگر پنل هنوز ثبت تازه را ندیده باشد یا نود تازه ری‌استارت شده باشد، نود ثبت موفق را تا تأیید پنل نگه می‌دارد و دوباره اعمالش می‌کند تا خریدار پیام موفقیت نگیرد ولی DNS از IP جدید جواب ندهد. پاک‌سازی بعد از تأیید پنل، انقضا، حذف یا غیرفعال‌شدن حساب و واگذاری IP به حساب زندهٔ دیگر امن است.
- **پنل هاست**: درآمد و سفارش‌های اخیر دیگر به نقش operator نشان داده نمی‌شود. در تساوی تخفیف کمپین و خرید اول، کد تخفیف خریدار بی‌مورد مصرف نمی‌شود. تمدید دیگر انقضای پرداختی اشتراک را کوتاه نمی‌کند و موفقیت دروغین نمی‌دهد. ارسال دوبارهٔ رسید سفارش ردشده سقف موجودی را دور نمی‌زند.
- **پنل سرور، ربات و مینی‌اپ**: سقف موجودی در ارسال دوبارهٔ رسید و هنگام تأیید هم چک می‌شود و تمدید مستثناست. تغییر رمز نماینده قفل تلاش گرفت تا حدس نامحدود رمز فعلی با نشست دزدیده‌شده ممکن نباشد. خطای ذخیره در ارسال دوبارهٔ رسید ربات دیگر سفارش یتیم با پول کم‌شده نمی‌سازد. مالک فعلی پنل دستی هنگام توقف فروش می‌تواند تمدید کند، ولی فروش تازه و تست همچنان بسته است. تنظیمات LDAP دیگر از مسیر وضعیت تأیید دومرحله‌ای به viewer و operator لو نمی‌رود.
- دستور نصب نود همان قبلی است و عوض نشده؛ پنل را آپدیت کنید و نود را از داخل پنل به‌روز کنید.

v1.2.33: an IP registration made on the node's own portal can no longer silently revert — the node keeps the successful registration pending and reapplies it on every sync until the panel echoes it back, so a buyer no longer gets a success message while DNS refuses the new IP; cleanup on panel echo, expiry, account deletion/disable, IP handover to another live account and cap trim is safe. On the host panel, revenue and recent orders no longer leak to the operator role, a campaign/first-buy discount tie no longer consumes the buyer's coupon in the bot or mini-app, renewal never shortens a paid expiry or reports false success, and resending a rejected order's receipt cannot bypass the stock cap. On the server panel, stock is checked on receipt resend in the bot and mini-app and again at approval (renewals exempt), reseller password change gained the shared lockout, a save failure on bot receipt resend rolls back instead of leaving an orphan pending order with wallet money taken, an existing manual-panel owner can renew while panel sales are paused (new sales and trials stay closed), and LDAP configuration no longer leaks to viewer/operator through the 2FA status route. The node install command is unchanged.

# RMD PANEL v1.2.32

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.2.32

- **آپدیت داخل پنل**: بکاپ قبل از آپدیت دیگر با سقف مطلق ۱۸۰ ثانیه روی هاست کند نمی‌میرد؛ فایل‌ها بدون فشرده‌سازی ذخیره می‌شوند، مهلت بر اساس پیشرفت واقعی است و خطای احتمالی دقیقاً می‌گوید چند بایت از چند فایل در چند ثانیه نوشته شده. اعتبارسنجی بکاپ هنگام ساخت سبک شد و بررسی کامل هنگام برگشت انجام می‌شود.
- **بازی و DNS ساده**: حلقهٔ echo آی‌پی نود بسته شد؛ گزارش heartbeat دیگر آی‌پی عمومی ثبت‌شده را بازنویسی نمی‌کند تا اصلاح مدیر با heartbeat بعدی برنگردد و پاسخ‌های پروکسی به آی‌پی مرده نروند. آی‌پی تأییدشده در هر heartbeat روی handler جاری اعمال می‌شود تا بازسازی handler آن را کهنه نگه ندارد.
- **فروش پنل سرور**: توقف فروش حالا هنگام ساخت سفارش هم اعمال می‌شود و دکمهٔ قدیمی یا مینی‌اپ نمی‌تواند از آن رد شود. کلید ماه پلن در پورتال نماینده درست شد تا پلن ماهانه بی‌صدا مادام‌العمر نشود و مینی‌اپ مدت ماه+روز را درست نشان می‌دهد. فیلدهای تعداد دستگاه، سقف موجودی و دسته‌بندی به پلن فروش سرور آمد؛ تعداد دستگاه روی سفارش snapshot می‌شود و تحویل همان را می‌دهد (اصلی حداکثر ۱۶، نماینده حداکثر ۵) و موجودی هنگام ساخت سفارش شمرده می‌شود. خطای ذخیرهٔ کد تخفیف در ربات دیگر موفقیت دروغین نمی‌دهد.
- **پنل هاست**: یادآوری پایان ترم پنل دستی و Pay as you go واقعاً فرستاده می‌شود. تمدید کاربر مادام‌العمر دیگر موفقیت دروغین نمی‌دهد. متن و خروجی تم نماینده برند مستر را نشان نمی‌دهد. در تساوی تخفیف کمپین، کد تخفیف خریدار بی‌مورد مصرف نمی‌شود.
- دستور نصب نود همان قبلی است و عوض نشده؛ پنل را آپدیت کنید و نود را از داخل پنل به‌روز کنید.

v1.2.32: the pre-update backup no longer dies on an absolute 180s cap on a slow shared host — entries are stored uncompressed, the deadline is progress/stall-based with a generous ceiling, and a failure names bytes/files/elapsed. The node public-IP echo loop is closed: a heartbeat report never overwrites an existing public server_ip, so an admin correction sticks and proxied answers stop rewriting to a dead address; the confirmed IP is applied idempotently on every heartbeat so a rebuilt handler cannot keep it stale. On the server panel, sales pause is enforced at order creation (stale buttons and the mini-app cannot buy through it), the reseller portal plan-months key is fixed so a monthly plan no longer silently becomes lifetime, the mini-app shows months+days correctly, and sales plans gain max_clients/stock_limit/category with an order-time device-cap snapshot (16 master, 5 reseller) and stock counted at order creation. Coupon creation in the bot no longer reports success when the save fails. On the host panel, manual/PAYG panel-term reminders actually send, lifetime renew/extend is no longer a false success, reseller theme text/export carries no master brand, and a campaign-tie discount no longer consumes the buyer's coupon. The node install command is unchanged.

# RMD PANEL v1.2.31

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.2.31

- **آپدیت داخل پنل**: علت گیر فاز نصب پیدا و اصلاح شد؛ فاز حذف دیگر کل درخت نصب را نمی‌گردد و فقط فایل‌های مدیریت‌شده (ریشه و assets) را بررسی می‌کند، پس پوشه‌های بزرگ هاست آپدیت را ده دقیقه معطل نمی‌کنند. قفل آپدیت وسط نصب زنده دیگر گرفته نمی‌شود، نصب نیمه‌کاره با دیدن نسخهٔ جدیدِ فقط یک فایل «موفق» اعلام نمی‌شود و کامل‌بودن درخت با هش فایل‌ها ثابت می‌شود. بلافاصله بعد از نصب، Restart و بررسی سلامت شروع می‌شود و گیر پاک‌سازی بکاپ آپدیت سالم را خراب نمی‌کند. بنر وضعیت هنگام نصب و صفحهٔ آپدیت زنده تازه می‌شود.
- **بازی و DNS ساده**: hostهای مشخص پریست‌ها (مثل ورود Xbox و کپچای Roblox) حالا واقعاً فقط خودشان پروکسی می‌شوند و زیردامنه‌هایشان ترافیک نامربوط را به نود نمی‌فرستند؛ zoneهای واقعی بازی مثل قبل کامل پوشش دارند. ثبت IP تازه روی IP حساب منقضی دیگر با heartbeat پس گرفته نمی‌شود و تمدید یا فعال‌سازی دوبارهٔ حساب قدیمی روی IP گرفته‌شده با پیام روشن رد می‌شود، نه قطع‌شدن هر دو. کش upstream دیگر یکجا خالی نمی‌شود.
- **پول و فروش پنل سرور**: موجودی شروع Pay as you go دقیقاً مبلغ پرداختی است و تخفیف موجودی رایگان نمی‌سازد. رسید کارت‌به‌کارت و تمدید خودکار برای ربات نماینده هم اجرا می‌شود، تأخیر خودکار واقعی است و سفارش بدون رسید خودکار تأیید نمی‌شود. تمدید اشتراک حجم باقی‌مانده را نگه می‌دارد و حجم پلن جدید به آن اضافه می‌شود. تمدید همگانی ناموفق‌ها را صادقانه گزارش می‌کند و اجرای دوباره فقط همان‌ها را تلاش می‌کند.
- **نقش‌ها و امنیت**: ادمین اضافه (viewer/operator) در هر دو پنل می‌تواند تأیید دومرحله‌ای خودش را فعال کند و حدس کد با قفل تلاش بسته شد. تغییر رمز مدیر اصلی و تنظیمات LDAP تأیید دومرحله‌ای می‌خواهد. ماتریس خواندن نقش‌ها با متن پنل یکی شد و لوگو و برند مستر روی دامنهٔ نماینده با توکن بیگانه لو نمی‌رود. سقف دستگاه پلن هاست واقعی شد (اصلی حداکثر ۱۶، نماینده حداکثر ۵) و متن تحویل همان عدد واقعی را نشان می‌دهد.
- دستور نصب نود همان قبلی است و عوض نشده؛ پنل را آپدیت کنید و نود را از داخل پنل به‌روز کنید.

v1.2.31: the in-panel update sync phase no longer walks the whole install tree, so large host directories cannot stall an update for minutes; a live sync can no longer be taken over at 120s, a half-finished sync is no longer declared successful from app.py's version alone (the journal now carries file hashes and completeness is proven), restart/health starts immediately after sync, and the update page shows the journal banner with live refresh. Named preset hosts are now truly exact-only in the matcher instead of silently covering all subdomains, a fresh IP bind on a dead holder's address is no longer revoked by heartbeat, and reviving an old account onto a taken IP is refused plainly instead of cutting both customers. On the server panel, Pay-as-you-go starting credit equals the amount actually paid, card-receipt review and auto-renewal now run for reseller bots too with honest delays and no receipt-less auto-approval, DNS renewal keeps remaining volume and adds the new plan on top, and bulk renewal reports failures honestly and retries only those. Extra admins (viewer/operator) can enrol their own 2FA in both panels with lockout on code guessing, primary password and LDAP changes require step-up reauth, role read matrices match the UI, master branding no longer leaks on reseller domains via foreign tokens, and host plan device caps are real (16 master, 5 reseller) with honest delivery text. The node install command is unchanged.

# RMD PANEL v1.2.30

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.2.30

- **آپدیت داخل پنل**: بکاپ قبل از آپدیت دیگر کل درخت نصب را زیپ نمی‌کند؛ فقط فایل‌های runtime مدیریت‌شده بکاپ می‌شوند و لاگ، کش و پوشهٔ داده وارد بکاپ نمی‌شوند. سقف حجم و مهلت داخل هر فایل اعمال می‌شود و اگر بکاپ شکست بخورد علت دقیق در پیام و لاگ می‌آید. اتصال ربات فروش سقف صف دیتابیس گرفت و لاگ قفل دیتابیس نمونه‌برداری شد تا ثبت IP و heartbeat زیر موج پیام خفه نشوند.
- **بازی و DNS ساده**: دو پاسخ مشکوک فیلترینگی دیگر upstream سالم سوم را کنار نمی‌زنند؛ با اولین پاسخ مشکوک بقیه همان لحظه شروع می‌شوند و پاسخ واقعی در مهلت کوتاه می‌تواند برنده شود. اگر UDP به upstream خطا بدهد، همان کوئری داخل همان بودجه روی TCP دوباره تلاش می‌شود. آدرس خصوصی داخل پاسخ مخلوط عمومی/خصوصی به کنسول و گوشی نمی‌رسد، ولی نام مستقیم داخلی عمدی دست نخورده می‌ماند. handler جایگزین نود IP عمومی، پورت‌های رله و محدودکننده را ارث می‌برد و هنگام توقف اول DNS بسته می‌شود بعد رله.
- **پنل سرور و API**: وضعیت آنلاین نود در همهٔ سطح‌های API و نمای اصلی یکی شد و نود در انتظار، ردشده یا degraded دیگر آنلاین خوانده نمی‌شود. تأیید دستی سفارش آنلاین پرداخت‌نشده فقط با مدیر اصلی ممکن است و ادمین اضافه و نماینده فقط رسید کارت را تأیید می‌کنند. خطای ذخیرهٔ نشست مینی‌اپ دیگر موفقیت دروغین نمی‌دهد. مثال‌های مستندات API با پورت و مسیر مخفی پنل یکدست شدند.
- دستور نصب نود همان قبلی است و عوض نشده؛ پنل را آپدیت کنید و نود را از داخل پنل به‌روز کنید.

v1.2.30: the pre-update backup now archives only managed runtime files instead of the whole install tree, so logs, caches and the data directory can no longer stall or break an in-panel update; size and per-file deadlines are enforced inside large files and backup failures report their real cause. The sales bot database connection is queue-bounded and database-lock logging is sampled. Two suspect filtering answers no longer outvote a healthy third upstream, UDP upstream errors retry over TCP inside the same budget, private addresses are stripped from mixed public/private suspect answers while intentional custom-direct names stay untouched, replacement node handlers inherit the confirmed public IP, bound relay ports and rate limiter, and shutdown closes DNS before the relay. Node online status is one verdict across the public API and main view, manual approval of an unpaid online order is primary-admin only, mini-app session save failures return an honest error, and API examples match the random port and hidden admin path. The node install command is unchanged.

# RMD PANEL v1.2.29

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.2.29

- **آپدیت داخل پنل**: علت کندی چک تکراری پیدا و اصلاح شد؛ خطای مرگ شبکه‌ای لاین‌ها حالا به خطای نهایی می‌رسد و fallback بی‌موقع به API گیت‌هاب بعد از stall اجرا نمی‌شود؛ deadline لاین مستقیم پایتون دیگر با trickle هدر/بدنه رد نمی‌شود؛ دانلود زیپ مهلت اتصال و grace بایت اول واقعی گرفت، mirror روی مرگ شبکه‌ای رد می‌شود و خلاصهٔ خطای لاین‌ها در پیام نتیجه می‌آید؛ چک موفق تازه کش کوتاه دارد، پیام join صادقانه شد و صفحهٔ آپدیت هنگام چک خودش را تازه می‌کند. وبهوک و callback پرداخت سقف صف دیتابیس گرفتند تا ثبت IP وسط موج پیام 503 نگیرد.
- **بازی و DNS ساده**: ثبت IP تازه دیگر وسط heartbeat با گزارش قدیمی نود بازنویسی و گم نمی‌شود؛ resolver تکراری هم‌خانواده از پیش‌فرض upstream حذف شد تا اجماع پاسخ suspect مستقل باشد؛ hop دوم زنجیرهٔ CNAME برای نام‌های direct هم یاد گرفته می‌شود؛ admission رله دیگر veto دانلود و نام forced-direct را از مسیر CNAME دور نمی‌زند؛ guard نام‌های NAT فقط داخل پریست پروکسی اعمال می‌شود.
- **نماینده و فروش**: در پنل سرور برداشتن تیک پلن نماینده واقعاً فروش را قطع می‌کند (خالی صریح یعنی هیچ‌کدام، مثل پنل هاست)؛ لغو پیام زمان‌بندی‌شده دیگر موفقیت دروغین نمی‌دهد و تعداد ارسال‌شده/در صف را می‌گوید؛ سقف پیام زمان‌بندی‌شده و سقف‌های ذخیرهٔ فروشگاه آمد؛ پاسخ تیکت وضعیت تحویل واقعی را گزارش می‌کند و تیکت answered هم پاسخ و بستن می‌گیرد؛ قیمت پلن فعال با تغییر گروهی صفر نمی‌شود؛ URL وبهوک داخلی و payload تحویل برای کلید scoped لو نمی‌رود.
- دستور نصب نود همان قبلی است و عوض نشده؛ پنل را آپدیت کنید و نود را از داخل پنل به‌روز کنید.

v1.2.29: the slow repeat update check is fixed at the root -- lane network-death flags now reach the final error so the doomed GitHub API fallback no longer runs after a stall, the direct Python lane deadline can no longer be trickled past, zip download gets a real connect timeout and slice-aware first-byte grace, the mirror candidate is skipped on network death, lane diagnostics land in the stored result, a fresh successful check is briefly cached, the join message is honest and the update page auto-refreshes while checking. Telegram webhook and payment callback posts get a bounded database queue so IP registration stops taking 503 under message bursts. A fresh IP registration can no longer be overwritten and lost by an in-flight node heartbeat, the duplicate same-provider upstream resolver is dropped so suspect consensus is independent, second CNAME hops are learned for direct names too, relay admission no longer bypasses the download/forced-direct veto through a CNAME chain, and the NAT-name guard only applies inside proxied presets. On the server panel, unticking a reseller's plan really cuts sales (explicit empty means none, host parity); scheduled-broadcast cancel stops claiming false success and reports sent/queued counts; scheduled-message and shop-save caps landed; ticket replies report real delivery and answered tickets can be replied to and closed; bulk price changes cannot zero an active plan; loopback webhook URLs and delivery payloads no longer leak to scoped keys. The node install command is unchanged.

# RMD PANEL v1.2.28

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.2.28

- **آپدیت داخل پنل و ثبت IP**: چک آپدیت دیگر با fallback بی‌موقع به API گیت‌هاب کش نمی‌شود و deadline مطلق در همهٔ فازهای دانلود و ریدایرکت اعمال می‌شود؛ بودجهٔ چک ۱۲۰ ثانیه شد و هر لاین سهم واقعی با رزرو برای لاین‌های بعدی می‌گیرد. بوک‌کیپینگ چک دیگر جلوتر از ثبت IP خریدار در صف نویسندهٔ دیتابیس نمی‌ایستد و ثبت IP صف پیوسته با سقف کلی دارد تا وسط آپدیت 503 نگیرد. بنر شکست چک بر بنر کهنه مقدم شد.
- **بازی و سرویس با DNS ساده**: بازبینی رلهٔ برقرار هنگام خطای موقت lookup زنجیرهٔ CNAME دیگر رلهٔ سالم بازی را قطع نمی‌کند (پذیرش اتصال تازه همچنان fail-closed است)؛ سقف یادگیری SRV به‌ازای هر IP شد تا یک مشتری جدول را پر نکند؛ پاسخ خالی SRV از upstream فیلترشده دیگر کش نمی‌شود؛ هاست‌های دقیق لاگین Xbox/Minecraft به پریست اضافه شدند؛ ECS از lookup خود رله حذف شد.
- **امنیت و پول**: تناقض delta/action در API عمومی کیف‌پول رد می‌شود؛ اسکوپ مرکزی main/master در هر دو پنل یکی شد؛ پورتال نماینده دیگر موفقیت دروغین نمی‌دهد؛ آیدی منفی مینی‌اپ رد می‌شود؛ انتقال کیف‌پول به گیرندهٔ مسدود و مبلغ غیرصحیح درگاه رد می‌شوند.
- دستور نصب نود همان قبلی است و عوض نشده؛ پنل را آپدیت کنید و نود را از داخل پنل به‌روز کنید.

v1.2.28: update check no longer drags through a doomed GitHub API fallback after a network stall, the absolute attempt deadline now caps every download phase and redirect leg, check budget is 120s with per-lane slices reserving room for later lanes, update bookkeeping no longer queues ahead of buyer IP registration in the SQLite writer queue, IP registration gets a continuous queue with an overall replay cap so it stops taking 503 mid-update, and the check-failure banner outranks the stale banner. Established relay review is fail-open on transient CNAME-chain lookup errors (new admission stays fail-closed), SRV learning is capped per client IP, empty SRV answers from filtered upstreams are suspect and uncached, exact Xbox/Minecraft login hosts joined the preset, and ECS is dropped from the relay's own lookups. Public wallet API rejects delta/action contradictions, main/master scope aliases match on both panels, the reseller portal stops claiming false success, negative mini-app ids are rejected, and wallet transfers to blocked recipients plus non-integer gateway amounts are refused. The node install command is unchanged.

# RMD PANEL v1.2.27

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.2.27

- **آپدیت داخل پنل**: بودجهٔ چک آپدیت از ۶۰ به ۱۵۰ ثانیه رسید و هر لاین دانلود کف واقعی گرفت (متادیتا ۲۵ ثانیه، زیپ ۶۰ ثانیه)؛ قبلاً هر لاین فقط ۹ تا ۱۸ ثانیه برای دو مرحلهٔ ریدایرکت داشت و قبل از اولین بایت کشته می‌شد، درحالی‌که curl شل بدون سقف موفق بود. مهلت اتصال curl تا ۱۵ ثانیه، stall متادیتا ۳۰ ثانیه، و stall زیپ از اولین بایت با ۴۵ ثانیه مهلت و دو پنجرهٔ کم‌سرعت پیاپی حساب می‌شود تا stall-then-flood نمیرد. خطاهای DNS/گواهی/پروکسی دیگر لاین‌های باقی‌مانده را نمی‌کشند.
- **امنیت و پول**: ادمین اضافهٔ ربات دیگر نمی‌تواند سفارش خودش یا سفارش آنلاین پرداخت‌نشده را دستی تأیید کند و موجودی/اشتراک/اعتبار پنل بگیرد (هم‌سطح پنل هاست)؛ تأیید دستی آن‌ها فقط با مدیر اصلی است.
- دستور نصب نود همان قبلی است و عوض نشده؛ پنل را آپدیت کنید و نود را از داخل پنل به‌روز کنید.

v1.2.27: update-check budget rises 60s to 150s and every download lane gets a real slice floor (metadata 25s, zip 60s) -- lanes previously got 9-18s for two redirect legs and died before first byte while uncapped shell curl succeeded. Curl connect timeout is 15s, metadata stall 30s, and zip stall counts from first byte with 45s grace plus two consecutive low windows so stall-then-flood survives. DNS/certificate/proxy errors no longer kill remaining lanes. Extra bot admins can no longer approve their own or unpaid online orders to mint wallet/subscription/panel credit (host-panel parity); manual approval there is main-admin only. The node install command is unchanged.

# RMD PANEL v1.2.26

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.2.26

- **آپدیت داخل پنل**: لاین curl دانلود حالا stall را تشخیص می‌دهد و تلاش ساکت/کم‌سرعت را زود می‌کشد، لاین تکراری وقتی پروکسی نیست حذف شد، چک آپدیت سقف مشترک کوتاه‌تر و بودجهٔ رزرو برای SHA256SUMS گرفت، prefetch دیگر چک بعدی را قفل نمی‌کند و بنر «بررسی در حال انجام» فقط وقتی چک واقعاً در جریان است می‌آید.
- **بازی و سرویس با DNS ساده**: مقصد CNAME نام‌های مستقیم/دانلود (مثل تست آپلود PlayStation) برای همان مشتری مستقیم یاد گرفته می‌شود تا جدا پرسیده‌شده از رله نرود؛ پاسخ مشکوک فیلترینگی دیگر با prefetch کش سالم را مسموم نمی‌کند؛ سهمیهٔ تمام‌شده به‌جای REFUSED پاسخ مستقیم می‌دهد تا دستگاه نمیرد؛ پورت‌های relayable پنل با پورت‌های واقعاً bound یکی شدند؛ مقصد مردهٔ کش‌شده بعد از شکست dial باطل و یک بار تازه resolve می‌شود.
- **امنیت و پول**: دانلود/بازگردانی بکاپ فروش در پنل سرور رمز فعلی/دومرحله‌ای را واقعاً بررسی می‌کند؛ تم ایمپورت‌شدهٔ خود نماینده برای خودش فعال می‌شود؛ گارد ref خالی و پاریتی مبلغ/ارز درگاه‌ها با پنل هاست یکی شد.
- دستور نصب نود همان قبلی است و عوض نشده؛ پنل را آپدیت کنید و نود را از داخل پنل به‌روز کنید.

v1.2.26: curl update lane kills stalled attempts early, duplicate lanes are dropped without a proxy, update check gets a shorter shared budget with a reserved SHA256SUMS slice, prefetch no longer blocks the next check, and the checking banner only shows while a check really runs. CNAME targets of forced-direct/download names are learned direct per client, suspect filtered answers no longer poison the cache via prefetch, exhausted quota degrades to direct instead of REFUSED, panel relayable ports match actually-bound ports, and dead cached relay destinations are invalidated with one fresh resolve. Sales backup export/restore now really verifies password/TOTP, reseller-imported themes activate for their owner, and gateway ref/amount parity matches the host panel. The node install command is unchanged.

# RMD PANEL v1.2.25

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.2.25

- **آپدیت داخل پنل**: دانلود آپدیت حالا لاین curl هم دارد و تلاش‌ها بین curl و پایتون یکی‌درمیان‌اند؛ همان لاین که روی هاست زنده زیپ را زیر یک ثانیه می‌گرفت، درحالی‌که لاین پایتون تا 1.2.20 صفر بایت می‌مرد. ریدایرکت‌ها را curl دنبال نمی‌کند و هر آدرس قبل از درخواست بعدی با لیست مجاز سنجیده می‌شود؛ بررسی SHA256 سر جایش است. retry ذخیرهٔ نتیجهٔ چک آپدیت دیگر با rollback داده را دور نمی‌اندازد.
- **بازی و سرویس با DNS ساده**: نام تست آپلود PlayStation ‏(post) کنار ena/get مستقیم شد تا دانلود و آپلود روی یک مسیر باشند (زنده: دانلود 55.7Mbps و آپلود 12.6kbps)؛ دامنه‌های Photon/Exit Games ‏(بک‌اند چندنفرهٔ استامبل گایز، UDP) صریحاً مستقیم قفل شدند؛ هدف SRV مربوط به UDP روی پورت رلهٔ TCP دیگر به IP نود نمی‌رود؛ نشست حضور ساکت رله تا یک ساعت قطع نمی‌شود؛ روی IP مشترک CGNAT مشتری سهمیه‌تمام‌شده دیگر مشتری دوم دارای سهمیه را نمی‌بندد؛ سقف انتظار heartbeat نود با interval بزرگ خنثی نمی‌شود.
- **امنیت و پول**: کلید API با دسترسی admin با دومرحله‌ای روشن دوباره ساخته/چرخانده می‌شود (احراز تکراری کد را دوبار مصرف می‌کرد)؛ قفل ثبت IP اشتراک به‌ازای IP+اشتراک شد تا لینک لو رفته خریدار واقعی را قفل نکند؛ ثبت دستی IP چندپخشی/رزرو رد می‌شود و IP سالم را بیرون نمی‌اندازد؛ بخش نامعتبر تنظیمات نماینده دیگر «ذخیره شد» دروغ نمی‌گوید.
- دستور نصب نود همان قبلی است و عوض نشده؛ پنل را آپدیت کنید و نود را از داخل پنل به‌روز کنید.

v1.2.21: update downloads alternate a curl lane (the lane that fetched the zip in <1s on the live host while the Python lane died at zero bytes through 1.2.20) with the Python lane; curl never follows redirects itself, each Location is allowlist-validated first, and the SHA256 pin is unchanged. Update-check persist retries no longer rollback the result away. PlayStation post joins ena/get direct so download/upload share a leg (live 55.7 Mbps vs 12.6 kbps); Photon/Exit Games UDP names are pinned direct; UDP SRV targets on TCP relay ports resolve direct; silent presence relays survive an hour; a quota-exhausted shared-CGNAT holder no longer blocks the paying second holder; heartbeat failure wait stays capped at large intervals. Admin-scope API keys work again with TOTP on, subscription IP lockout is per IP+token, multicast/reserved manual IPs are refused, and unknown reseller settings sections no longer report false success. The node install command is unchanged.

# RMD PANEL v1.2.18

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.2.18

- **بازی و سرویس با DNS ساده**: NXDOMAIN و پاسخ sinkhole (0.0.0.0 و آدرس خصوصی) سریع‌ترین resolver فیلترکننده دیگر برنده و کش نمی‌شود؛ اگر upstream سالم جواب واقعی بدهد همان برنده است. ثبت IPv6 روی نود IPv4-only دیگر «موفق» اعلام نمی‌شود و IP سالم قبلی را بیرون نمی‌اندازد؛ IP دستی CGNAT مثل ثبت خودکار پذیرفته می‌شود. حساب منقضی/غیرفعال دیگر IP بازیافتی را برای خریدار جدید قفل نمی‌کند و روی نود چندپنلی، دارندهٔ اول IP مشترک CGNAT سرویس می‌گیرد نه مرگ هر دو. پورت‌های relay با کانفیگ واقعی نود همگام شدند و SRV-direct برای هر مشتری جدا و کوتاه شد. ترتیب upstream بر اساس latency و خطای اندازه‌گیری‌شده است.
- **آپدیت داخل پنل و بنر قفل**: رکورد آپدیت هم‌نسخه بعد از نصب دستی دیگر بنر «در حال انجام» نگه نمی‌دارد و هر فاز سقف مطلق دارد؛ انتظار پشت قفل دانلود دیگر پیشرفت حساب نمی‌شود؛ resolve پروکسی و پروب سلامت سقف‌دار شد؛ بنر دوتایی و صفرشدن تایمر با رفرش اصلاح شد؛ نویسنده‌های پس‌زمینه سقف صف گرفتند تا ثبت IP وسط آپدیت 503 نگیرد.
- **امنیت و پول**: ادمین اضافهٔ ربات دیگر ادمین اصلی را بن نمی‌کند؛ تمدید دستی ربات اشتراک lifetime را محدود و از سقف مدت پنل نماینده رد نمی‌شود؛ continue-payment مینی‌اپ هنگام شکست ذخیره rollback دارد؛ رنج‌های خاص IPv6 در همهٔ مسیرها public حساب نمی‌شوند؛ فیلدهای مشتق از کیف‌پول و متن‌های ربات نماینده به کلید read نشت نمی‌کنند.
- دستور نصب نود همان قبلی است و عوض نشده؛ پنل را آپدیت کنید و نود را از داخل پنل به‌روز کنید.

v1.2.18: a filtered resolver's fast NXDOMAIN/sinkhole no longer wins or gets cached while a healthy upstream answers; IPv6 registration is refused on the IPv4-only node instead of evicting the working IPv4, and manual CGNAT binds like detected; expired/disabled holders no longer block recycled IPs and the first cross-panel holder of a shared CGNAT address keeps service; relay ports sync with the node's real bound set and SRV-direct is per-client; upstreams launch by measured latency/error. Same-version update records no longer banner after a manual install, phases have absolute caps, download-mutex waiting is not progress, proxy/probe resolves are bounded, duplicate banners and timer resets are fixed, and background writers are queue-capped so IP registration stops 503ing mid-update. Extra bot admins cannot ban the primary, bot manual extend keeps lifetime and the panel-term cap, miniapp continue-payment rolls back on save failure, special IPv6 ranges are never public, and wallet-derived reseller fields no longer leak to read keys. The node install command is unchanged.

# RMD PANEL v1.2.17

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.2.17

- **بازی و سرویس با DNS ساده**: رکورد SRV دامنهٔ دلخواه دیگر نمی‌تواند نام بازی را برای همهٔ مشتری‌ها direct و از رله خارج کند (فقط SRV داخل زون پروکسی با هدف پروکسی یاد گرفته می‌شود)؛ بافر دریافت UDP نود ۱۲۳۲ بایت شد تا کوئری EDNS بزرگ‌تر از ۵۱۲ بایت بریده نشود؛ IP قدیمی بعد از ثبت IP جدید از اسنپ‌شات نود پاک می‌شود تا دارندهٔ بعدی آدرس مبهم/REFUSED نگیرد؛ مشتری سهمیه‌تمام‌شده در پنل هاست هم مثل سرور می‌تواند IP تازه ثبت کند.
- **آپدیت داخل پنل**: لینک دانلود کهنه یا مخزن اشتباه از کش دیگر کاندیدای دانلود نمی‌شود و فقط زیپ رسمی همین مخزن گرفته می‌شود؛ کاندیدایی که بعد از چند بایت استال کند بقیه را نمی‌کشد؛ heartbeat نود زیر قفل دیتابیس بودجهٔ کلی دارد و replay زامبی صف را شلوغ نمی‌کند تا اعمال تنظیمات دقیقه‌ها طول نکشد؛ چک خارجی DNS ساده با چند تلاش UDP و hysteresis نوسان نمی‌کند.
- **امنیت و پول**: صفحهٔ «پرداخت قبلاً تأیید شده» کال‌بک فقط بعد از verify موفق می‌آید؛ هدیه و ارسال مجدد رسید مینی‌اپ سرور هنگام خطای ذخیره rollback می‌شوند و بی‌صدا persist نمی‌شوند.
- دستور نصب نود همان قبلی است و عوض نشده؛ پنل را آپدیت کنید و نود را از داخل پنل به‌روز کنید.

v1.2.17: arbitrary SRV records can no longer poison a game name direct for the whole tenant (only proxied-zone SRV with a proxied target is learned); node UDP receive buffer is 1232 bytes so EDNS queries over 512B are not truncated; stale IPs are pruned from the node routing snapshot on re-registration; quota-exhausted host-panel buyers can bind a fresh IP like on the server panel. Stale/foreign-repo update zip URLs are never download candidates again, a stalled candidate no longer kills the update, node heartbeat replay is time-budgeted so config apply stops taking minutes, and the plain-DNS external probe retries UDP with hysteresis. The already-confirmed gateway callback page requires successful verification; miniapp gift/receipt-resend roll back on save failure instead of silently persisting. The node install command is unchanged.

# RMD PANEL v1.2.16

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.2.16

- **بازی و سرویس با DNS ساده**: حساب منقضیِ فعال‌نما دیگر آدرس مشترک CGNAT را در اسنپ‌شات نود نمی‌قاپد و حساب زنده را بی‌DNS نمی‌گذارد؛ مشتریِ سهمیه‌تمام‌شده هم می‌تواند IP تازه ثبت کند تا DNS مستقیمش نمیرد (سهمیه فقط روی رله اعمال می‌شود)؛ سقف انتظار heartbeat نود ۳۰ ثانیه و جیتر فقط کاهنده شد تا نود فلپ آفلاین/آنلاین نزند و ثبت IP و تنظیمات دقیقه‌ها دیر نرسند.
- **آپدیت داخل پنل**: هر آدرس کاندیدای زیپ بودجهٔ جدا دارد و کاندیدای گیرکرده با صفر بایت بقیه را نمی‌کشد؛ 404 پنجرهٔ انتشار ریلیز گذرا و قابل retry شد؛ انتظار هدر سقف ۲۵ ثانیه گرفت و برش اتصال هر IP حداقل ۱۰ ثانیه شد تا دست‌دهی TLS روی هاست فیلترشده خفه نشود؛ lease چک آپدیت فقط توسط صاحبش پاک می‌شود.
- **امنیت و پول**: موجودی کیف‌پول نماینده‌ها دیگر داخل نمای نماینده به کلید API بدون wallet:write نشت نمی‌کند؛ صفحهٔ موفقیت کال‌بک درگاه برای سفارش تأییدشده فقط بعد از verify می‌آید و تعارض تراکنش صفحهٔ خطا می‌دهد نه «در حال آماده‌سازی»؛ لوگوی نماینده تا ۲۰۰KB دیگر کل ذخیرهٔ تنظیمات را نمی‌شکند.
- دستور نصب نود همان قبلی است و عوض نشده؛ پنل را آپدیت کنید و نود را از داخل پنل به‌روز کنید.

v1.2.16: expired-but-enabled holders no longer claim a shared CGNAT address in node snapshot normalisation; quota-exhausted clients can still bind a fresh IP (quota degrades proxied traffic only); node heartbeat failure wait caps at 30s with downward-only jitter so config/IP delivery stops taking minutes and the node stops flapping. Each update-zip candidate URL gets its own budget slice and a zero-byte stall moves to the next candidate; release-window 404 is transient; header wait caps at 25s and per-IP connect slices floor at 10s; the update-check lease is cleared only by its owner. Reseller wallet balances no longer leak inside the reseller view to keys without wallet:write; gateway callback success for an approved order requires verification and tx conflicts fail instead of promising provisioning; 200KB reseller logos no longer break the whole settings save. The node install command is unchanged.

# RMD PANEL v1.2.15

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.2.15

- **بازی و سرویس با DNS ساده**: تمام‌شدن سهمیه دیگر کل DNS دستگاه را نمی‌کشد و فقط پروکسی refuse می‌شود؛ AAAA و HTTPS/SVCB همهٔ نام‌های مستقیم سینک می‌شوند تا کنسول/گوشی روی مسیر IPv6/QUIC خراب نرود؛ هدف SRV با پورت غیرقابل‌رله (مثل 25565) مستقیم resolve می‌شود نه به IP نود؛ برچسب‌های nat/ice/webrtc داخل زون پروکسی مستقیم‌اند؛ پنجرهٔ TTL کش ۵ ثانیه تا ۱ ساعت شد؛ هاست‌های دانلود Epic تا download9 وتو شدند.
- **آپدیت داخل پنل**: بدنهٔ کامل متادیتا (همان ۲۲ بایت panel-version.json) دیگر با deadline کشته نمی‌شود؛ پاسخ 416 با مجموع برابر بافر، همان بافر کامل را برمی‌گرداند؛ متادیتا ترتیبی و تک‌اتصاله گرفته می‌شود و SHA256SUMS فقط برای نسخهٔ تازه‌تر؛ claim چک آپدیت lease واقعی شد تا fetch موازی چند worker لین را خفه نکند؛ بنر «بازیابی آپدیت قبلی» بدون journal دیگر برنمی‌گردد.
- **امنیت**: کلید read در پنل هاست دیگر موجودی کیف‌پول نمی‌خواند؛ کلید API لغوشده با PATCH دوباره زنده نمی‌شود؛ رنج‌های خاص IPv6 (NAT64 و site-local و ORCHID و SRv6) در وبهوک هاست public حساب نمی‌شوند.
- دستور نصب نود همان قبلی است و عوض نشده؛ پنل را آپدیت کنید و نود را از داخل پنل به‌روز کنید.

v1.2.15: quota exhaustion degrades to direct-only instead of killing the whole device DNS; AAAA/HTTPS/SVCB sink for every direct name; SRV targets on unrelayable ports resolve direct; nat/ice/webrtc labels are forced-direct; cache TTL window is 5s..1h; Epic download hosts through download9 vetoed. Complete metadata bodies survive the update deadline, 416 with matching total returns the held buffer, metadata fetch is sequential with sums only for a newer version, the update-check claim is a real lease, and the recovery banner no longer returns without a journal. Host read keys cannot read wallets, revoked API keys cannot be resurrected via PATCH, and special IPv6 ranges are not public for host webhooks. The node install command is unchanged.

# RMD PANEL v1.2.14

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.2.14

- **بازی و سرویس با DNS ساده**: آدرس بازیافتی CGNAT که حساب منقضی/غیرفعال نگهش داشته بود دیگر مشتری زنده را مبهم و DNS را REFUSED نمی‌کند؛ چت XMPP از upstream همان tenant و با fallback بین رکوردهای SRV وصل می‌شود، نه resolver سیستم و فقط رکورد اول؛ Custom Direct روی نام STUN/دانلود دیگر AAAA/HTTPS واقعی نشت نمی‌دهد؛ ECS دیگر سقف UDP 1232 را به 4096 برنمی‌گرداند.
- **آپدیت و فرمان نود**: چک آپدیت قبل از fetch به‌صورت اتمیک claim می‌شود تا هر بازدید صفحه روی worker دیگر تلاش و دانلود تازه نسازد؛ دانلود با بدنهٔ ناقص هم لاین پروکسی را امتحان می‌کند؛ دستور نصب مجدد زیر قفل دیتابیس دیگر بی‌صدا نگه داشته نمی‌شود و heartbeat هنگام فرمان/کانفیگ معلق سریع‌تر می‌شود.
- **امنیت و پول**: operator دیگر DNS را برای همه باز یا سرور را restart نمی‌کند؛ مبلغ دقیق Residesh کمتر از سفارش رد می‌شود؛ شارژ آنلاین کیف پول نماینده خطای ذخیره را موفقیت دروغین نمی‌دهد؛ URL/ref درگاه سخت‌گیر شد؛ کلید read کیف پول نمی‌خواند؛ سقف نشست مینی‌اپ هاست و داشبورد سرور آمد؛ حذف تم قابل retry شد.
- دستور نصب نود همان قبلی است و عوض نشده؛ پنل را آپدیت کنید و نود را از داخل پنل به‌روز کنید.

v1.2.14: recycled CGNAT addresses held by dead accounts no longer poison live tenants; XMPP SRV resolves through the tenant upstream pool with per-record policy and dial fallback; Custom Direct keeps forced-direct/downloads sink labels; ECS keeps the 1232 UDP cap. Update check is claimed atomically before fetch, partial-body downloads try the proxy lane, reinstall directives are delivered despite a locked stamp, and heartbeat polls fast while a command/config is pending. Operator can no longer open DNS to everyone or restart the server; Residesh under-amount exact-pay is refused; reseller wallet charge save errors are surfaced; gateway URL/ref validation hardened; read-scope keys cannot read wallets; session caps and idempotent theme delete. The node install command is unchanged.

# RMD PANEL v1.2.13

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.2.13

- **بازی و سرویس با DNS ساده**: پاسخ‌های UDP بزرگ‌تر از 1232 بایت دیگر روی مسیر هات‌اسپات/CGNAT fragment نمی‌شوند و stub روی TCP 53 ادامه می‌دهد؛ رکورد HTTPS/SVCB با Target پروکسی‌شده و hint واقعی دیگر رله را دور نمی‌زند؛ resolve مقصد رله کش و coalescing گرفت تا burst اتصال‌های استور/بازی بودجهٔ بالادست را خالی نکند.
- **آپدیت داخل پنل**: بدنهٔ صفر-بایت/کوتاه بدون Content-Length و 403 محدودیت GitHub دیگر با یک تلاش نمی‌میرند و روی لاین پروکسی retry می‌شوند؛ بودجهٔ زنده‌بودن فاز آپدیت از شروع هر فاز حساب می‌شود تا اجرای زنده takeover نشود و بنر قفل برنگردد. همین اصلاح در دانلودر سرور و نود هم آمد.
- **نماینده و امنیت**: تمدید lifetime دیگر سقف مدت پنل نماینده را دور نمی‌زند؛ URL ذخیره‌شدهٔ وبهوک هنگام تحویل دوباره اعتبارسنجی می‌شود (SSRF بسته شد)؛ ادمین اضافهٔ ربات دیگر ضداسپم را خاموش نمی‌کند؛ `behavior` در استایل inline تم حذف می‌شود.
- دستور نصب نود همان قبلی است و عوض نشده؛ پنل را آپدیت کنید و نود را از داخل پنل به‌روز کنید.

v1.2.13: UDP DNS answers capped at 1232 (no hotspot/CGNAT fragmentation, TC retry over TCP 53); HTTPS/SVCB records judged by Target so real hints cannot bypass the relay; relay destination resolution cached and coalesced. Zero/short chunked update bodies and GitHub 403s retry on the proxy lane in host, server and node downloaders; update phase liveness budgets run from phase start so a live run is not taken over. Lifetime renewals clamp to the reseller panel term; stored webhook URLs are revalidated at delivery; extra bot admins cannot disable antispam; theme inline style drops behavior. The node install command is unchanged.

# RMD PANEL v1.2.12

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.2.12

- **سرعت PlayStation و دانلود حجیم**: درخت‌های `dl.playstation.net` و `update.playstation.net` دیگر با گزینهٔ «دانلود بازی: باز» هم از رله نمی‌روند و مستقیم‌اند؛ همین پیش‌فرض باز بود که وتوی دور ۵۵ را برای مشتری معمولی خنثی می‌کرد و تست سرعت کنسول را روی رله 23kbps نشان می‌داد. پروفایل/آواتار و آپلود داخل همان درخت همچنان رله می‌شوند. نام‌های دانلود مستقیم هم دیگر AAAA/HTTPS/SVCB واقعی نمی‌گیرند تا کنسول روی مسیر IPv6/QUIC خراب نرود.
- بقیهٔ اصلاح‌های دور ۶۱ در v1.2.11 آمدند.
- دستور نصب نود همان قبلی است و عوض نشده؛ پنل را آپدیت کنید و نود را از داخل پنل به‌روز کنید.

v1.2.12: PlayStation bulk/update trees (dl.playstation.net, update.playstation.net) are no longer liftable by the per-client enable_downloads switch — every creation path defaults it on, which silently re-relayed the console speed test at 23 kbps; profile/upload hosts inside the tree stay proxied, and veto-direct names no longer leak real AAAA/HTTPS/SVCB. The node install command is unchanged.

# RMD PANEL v1.2.11

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.2.11

- **آپدیت پنل هاست**: اگر اتصال مستقیم هدر بگیرد ولی بدنهٔ زیپ صفر بایت بماند، تلاش بعدی از پروکسی محیطی (مسیر curl) می‌رود، نه تکرار مستقیم؛ بنر قفل آپدیتِ run مرده/واگذارشده دیگر روی worker دیگر زنده نمی‌شود.
- **DoH/DoT نود**: دستور heartbeat بدون بلوک transports دیگر فقط desired را ذخیره و فایروال را باز نمی‌کند؛ شنوندهٔ 853/8443 هم واقعاً اعمال می‌شود تا 8443 بسته نماند. درخواست DoH با متد غیر GET/POST قبل از bind لینک شخصی رد می‌شود و بدنهٔ بزرگ‌تر از سقف DNS صریحاً 413 می‌گیرد.
- **امنیت نود**: کلید pinشدهٔ gateway همان کلید امضاکننده است؛ کلید داخل بدنهٔ heartbeat اگر با امضاکننده یکی نباشد رد می‌شود و instance هم pin می‌شود تا credential کپی‌شده روی ماشین دوم heartbeat نزند.
- **پول و نماینده**: انتقال کیف پول مینی‌اپ هنگام خطای ذخیره هر دو طرف را برمی‌گرداند تا retry پول را دوبار جابه‌جا نکند؛ شارژ کیف پول پنل از وب رسید را هش و استفادهٔ مجدد همان عکس را رد می‌کند؛ ویرایش کاربر نماینده `expires_at_unix` را اعمال می‌کند و تمدید بعد از پایان مدت پنل در همهٔ شکل‌ها رد می‌شود، نه موفقیت دروغین.
- **مینی‌اپ و API**: tombstone منقضی‌نشدهٔ initData دیگر برای جا بازکردن حذف نمی‌شود (fail-closed)؛ تعریف دوم `_rest_bool` که yes/on/TRUE را نمی‌شناخت و toggle را برعکس می‌کرد حذف شد؛ `transports_disabled` موجود در کانفیگ نود هنگام rewrite نصاب حفظ می‌شود.
- دستور نصب نود همان قبلی است و عوض نشده؛ پنل را آپدیت کنید و نود را از داخل پنل به‌روز کنید.

v1.2.11: host update downloads switch to the ambient proxy lane after a zero-byte body (not only connect failures) and a wedged/taken-over run no longer resurrects the lock banner; a heartbeat without a transports block now applies the union to the 853/8443 listeners, not only desired-state/firewall; non-GET/POST DoH is refused before device-link bind and oversized DoH bodies get an explicit 413; gateway pinning uses the signing key (body key mismatch refused, instance pinned); mini-app wallet transfer rolls back on save failure; web panel-wallet card charges hash the receipt and refuse reuse; reseller client edit honours expires_at_unix and every extension shape hits the panel-term guard; unexpired initData tombstones are never evicted (fail closed); the shadowing second _rest_bool is gone; installer rewrites preserve transports_disabled. The node install command is unchanged.

# RMD PANEL v1.2.10

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.2.10

- **آپدیت و دانلود**: مسیر پروکسی دانلود آپدیت پنل هاست مهلت خواندن بدنه را از دست نمی‌دهد (نامزد صفر بایت روی هاست پروکسی‌محور)؛ دانلود آپدیت پنل سرور از پروکسی محیطی استفاده می‌کند و قفل آپدیت وسط دانلود طولانی کهنه نمی‌شود؛ نصاب‌ها روی connection-refused ریترای می‌کنند و ریدایرکت فقط HTTPS است؛ خلاصهٔ نصب نود بدون وضعیت تازهٔ فایروال ادعای «باز شد» نمی‌کند.
- **امنیت ورود و نشست**: قفل حدس رمز بر اساس سطح و حساب جدا شد تا ورود موفق نماینده شکست‌های مدیر را پاک نکند؛ بازیابی بکاپ همهٔ نشست‌ها را باطل می‌کند؛ لوگوی ذخیره‌شده هنگام سرو از روی بایت‌ها اعتبارسنجی می‌شود و Content-Type ذخیره‌شده (مثلاً از بکاپ دست‌کاری‌شده) اعتماد نمی‌شود.
- **DoH و نود**: کش لینک شخصی DoH با ابطال هم‌زمان سکرت باطل‌شده را زنده نمی‌کند؛ آدرس دوم پنل داخلی شنوندهٔ DoT/DoH هم می‌گیرد. آماده‌بودن بیرونی DoH/DoT همچنان فقط با probe واقعی اعلام می‌شود و موفقیت دروغین ساخته نمی‌شود.
- **پول و پشتیبانی**: تمدید مشتری در API هاست Idempotency-Key را رعایت می‌کند و commit پنهان sync ربات دیگر قفل تمدید دستی نماینده را پیش از ثبت idempotency آزاد نمی‌کند؛ پاسخ تیکتِ ارسال‌نشده دیگر در مینی‌اپ خریدار دیده نمی‌شود؛ پیام‌های LDAP هم‌segment گم نمی‌شوند؛ سقف نشست مینی‌اپ و قفل ایمپورت تم جلوی بادکردن state و گم‌شدن تم را می‌گیرد.
- دستور نصب نود همان قبلی است و عوض نشده؛ پنل را آپدیت کنید و نود را از داخل پنل به‌روز کنید.

v1.2.10: host update downloads through the ambient proxy keep the body read timeout (zero-byte candidate on proxy-only hosts); the Go panel update download honours the environment proxy and heartbeats its operation lock through long downloads; installers retry connection-refused and pin redirects to HTTPS; the node installer no longer claims the firewall opened without fresh status; login lockout is scoped per surface+account so a reseller success cannot clear admin failures; backup restore revokes all sessions; the stored subscription logo is re-validated from its bytes at serve time instead of trusting stored Content-Type; personal DoH link cache cannot resurrect an invalidated secret; the internal panel's second address gets DoT/DoH listeners too (external readiness still only from a real probe, never faked); host API client renewal honours Idempotency-Key and the reseller-bot sync no longer commits away the manual-renewal idempotency lock; undelivered ticket replies no longer show in the buyer mini-app; coalesced LDAP messages are not dropped; mini-app sessions are capped and theme import/delete is serialised. The node install command is unchanged.

# RMD PANEL v1.2.9

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.2.9

- **امنیت رسید و نشست**: سند رسید تلگرام دیگر نمی‌تواند HTML/اسکریپت را در origin پنل اجرا کند (فقط تصویر واقعی PNG/JPEG/WebP inline سرو می‌شود و بقیه attachment با CSP sandbox است؛ ربات هم سند غیرتصویری را رسید قبول نمی‌کند)؛ ریست رمز پنل نماینده از ربات همهٔ نشست‌های فعال نماینده را باطل می‌کند.
- **وبهوک**: کلید محدود `webhooks:write` دیگر نمی‌تواند وبهوک loopback ادمین را تست/فعال/ویرایش/حذف یا secret آن را بچرخاند — در هر دو پنل سرور و هاست فقط ادمین.
- **آپدیت و نصاب**: دانلود آپدیت پنل Go روی body هنگ‌کرده کل بودجه را نمی‌سوزاند (watchdog سکون و retry با resume) و `Retry-After` را رعایت می‌کند؛ نصاب دیگر symlink سالم `/etc/resolv.conf` را با ریزالور عمومی جایگزین نمی‌کند و وقتی نود داخلی خاموش است بخش resolver را رد می‌کند.
- **DoH و فرانت‌اند**: لینک شخصی DoH با چرخش سکرت/تغییر bind فوری باطل/تازه می‌شود (کش ۱۵ ثانیه‌ای + ابطال روی تغییر)؛ پیش‌نمایش تم ایمپورتی دیگر URL خارجی را قبل از sanitize لود نمی‌کند؛ خطای `/api/auth/me` دیگر لودینگ ابدی نمی‌سازد و خطا با تلاش دوباره نشان داده می‌شود.
- **ربات و پول**: سقف broadcast زمان‌بندی‌شده (۱۴۴۰ ساعت، متن ۳۰۰۰ نویسه، حداکثر ۱۰۰ pending) جلوی سرریز زمان و ارسال فوری ناخواسته را می‌گیرد؛ اعتبارسنجی درگاه Residesh در پنل سرور هم‌سطح هاست شد (کارت ۱۶رقمی، ref دقیق، مبلغ مثبت و نه کمتر از سفارش).
- دستور نصب نود همان قبلی است و عوض نشده؛ پنل را آپدیت کنید و نود را از داخل پنل به‌روز کنید.

v1.2.9: Telegram receipt documents can no longer run HTML/script in the panel origin (only real PNG/JPEG/WebP images are served inline, everything else is an attachment under a CSP sandbox, and the bot rejects non-image receipt documents); resetting a reseller panel password from the bot now revokes all active reseller sessions; limited `webhooks:write` keys can no longer test/enable/edit/delete or rotate the secret of admin loopback webhooks in either panel; the Go panel update download aborts stalled bodies and retries with resume instead of burning the whole budget and honours `Retry-After`; the installer no longer replaces a healthy `/etc/resolv.conf` symlink with public resolvers and skips resolver takeover when the internal node is off; personal DoH links invalidate immediately on secret rotation/bind changes (15s cache backstop); imported-theme preview no longer loads external URLs before sanitization; `/api/auth/me` errors no longer hang role loading; scheduled broadcasts are capped (1440h, 3000 chars, 100 pending) so time overflow cannot send immediately; Residesh gateway validation in the server panel now matches the host panel (16-digit card, exact ref, positive amount not below the order). The node install command is unchanged.

# RMD PANEL v1.2.8

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.2.8

- **آپدیت پنل هاست**: resolve آپدیت دیگر با وب‌هوک‌ها سمافور مشترک ندارد؛ هشت resolve هنگ‌کردهٔ وب‌هوک دیگر دانلود آپدیت را «busy / صفر بایت» نمی‌کند. چک TLS دامنه، درگاه پرداخت و LDAP هم resolve محدود با استخر جدا گرفتند.
- **امنیت نشست و نود**: نشست لغوشده دیگر در race به هویت ادمین اصلی نمی‌رسد؛ اثر انگشت کلید نود را خود پنل از کلید امضاشده می‌سازد (گزارش جعلی/اثر قدیمی قبول نیست)؛ SRV چت XMPP فقط پورت‌های 5222/5223 و دامنهٔ هم‌خانواده/مجاز را رله می‌کند؛ ریدایرکت دانلود نود فقط HTTPS است؛ رنج‌های NAT64 محلی/Teredo/ORCHID/SRv6 در رله بسته شدند؛ قانون `-m tcp` بدون `-p` دیگر UDP را باز حساب نمی‌کند.
- **ربات و مینی‌اپ و پول**: ادمین اضافه دیگر کانال جوین اجباری اضافه نمی‌کند؛ کال‌بک GET درگاه روی قفل دیتابیس replay نمی‌شود تا بودجهٔ کال‌بک نسوزد؛ مبلغ NaN/inf درگاه رد می‌شود؛ تخفیف محصول پنل در مینی‌اپ مثل خرید DNS quote می‌شود تا خریدار اضافه پرداخت نکند؛ سقف دستگاه مینی‌اپ 16 درست نمایش داده می‌شود؛ لینک اعتماد/بنر/لوگوی مینی‌اپ فقط https/t.me و عکس معتبر است.
- **راهنما و مستندات**: راهنمای اتصال DoH را فقط وقتی واقعاً آماده است نشان می‌دهد؛ اعتبارسنجی IP صفحهٔ اشتراک سخت‌گیر شد؛ اسناد نصب/آپدیت از نسخهٔ بتای قدیمی به نصاب‌های فعلی RMD رسیدند؛ نسخهٔ نصاب‌ها در ریلیز stamp می‌شود.
- دستور نصب نود همان قبلی است و عوض نشده؛ پنل را آپدیت کنید و نود را از داخل پنل به‌روز کنید.

v1.2.8: update resolve gets its own semaphore pool (hung webhooks no longer poison panel updates with busy/zero-byte), domain-TLS/gateway/LDAP resolves are bounded; revoked sessions cannot race into primary-admin identity; node key fingerprint is derived server-side from the signed key; XMPP SRV relay is restricted to 5222/5223 and same-registrable/policy domains; node download redirects are HTTPS-only; local NAT64/Teredo/ORCHID/SRv6 ranges are blocked in the relay; `-m tcp` without `-p` no longer opens UDP; extra bot admins cannot add forced-join channels; GET gateway callbacks are not replayed on DB lock; NaN/inf gateway amounts fail closed; mini-app panel-product discount quotes like DNS buy, device cap shows 16, trust/banner/logo URLs are allowlisted; connect guide gates DoH on real readiness; subscription IP validation is strict; install/update docs point at the current RMD installers and installer versions are stamped at release. The node install command is unchanged.

# RMD PANEL v1.2.7

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.2.7

- **آپدیت پنل هاست**: دانلود زندهٔ زیپ دیگر وسط سکوت هدر «مرده» حساب نمی‌شود تا دانلود موازی هر دو را زیر کف سرعت نکشد؛ اگر خروجی هاست فقط از پروکسی محیطی رد شود دانلودر بعد از شکست مستقیم از همان پروکسی می‌رود؛ محدودیت نرخ گیت‌هاب (Retry-After) رعایت می‌شود؛ partial خرابِ resume دیگر برای همیشه تکرار نمی‌شود؛ بنر شکست قدیمی بعد از نصب دستی روی نسخهٔ تازه نمی‌ماند.
- **DoH/DoT و فایروال نود**: قانون‌های negated در iptables/nftables (`! --dport 22` / `tcp dport != 22 drop`) دیگر «باز» خوانده نمی‌شوند تا پورت بسته با وضعیت OK پنهان نماند؛ خطای ساخت پوشهٔ دادهٔ نود در heartbeat دیده می‌شود.
- **بازی و رله**: رزولوشن مقصد رله اگر اول فقط IPv6 بگیرد کمی برای IPv4 صبر می‌کند؛ تغییر policy پلن، رلهٔ برقرار را هم قطع می‌کند.
- **امنیت و پول**: ادمین اضافهٔ ربات فروش دیگر نمی‌تواند مدیر اصلی شود یا کارت/درگاه/کیف پول را منحرف کند (فقط ادمین اصلی)؛ ساخت/چرخش/لغو کلید API و تغییر وبهوک در پنل هاست رمز فعلی می‌خواهد و کلید لغوشده با ویرایش زنده نمی‌شود؛ تمدید دستی نماینده و days_to_add کاربر با Idempotency-Key در هر دو پنل فقط یک بار اعمال می‌شود.
- دستور نصب نود همان قبلی است و عوض نشده؛ پنل را آپدیت کنید و نود را از داخل پنل به‌روز کنید.

v1.2.7: host update downloads are no longer declared dead mid-header-silence (no parallel-transfer throughput death), fall back to the ambient proxy when direct egress is cut, honour GitHub Retry-After, replace corrupt resume partials, and drop the stale failure banner after a manual install; negated iptables/nftables dport rules no longer read as open; relay target resolution waits briefly for IPv4 when AAAA answers first and established relays follow current plan policy; extra sales-bot admins can no longer take over the bot or redirect card/gateway/wallet (main admin only); host API-key/webhook mutations require reauth and revoked keys cannot be resurrected by edit; manual reseller renewal and client days_to_add honour Idempotency-Key in both panels. The node install command is unchanged.

# RMD PANEL v1.2.3

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.2.3

- **آپدیت پنل هاست**: تایم‌اوت سوکت دانلود زیپ دیگر از بودجهٔ اتصال به ارث نمی‌رسد؛ بدنه ۶۰ ثانیه سکوت مجاز دارد، stall-then-flood دیگر «خیلی کند» کشته نمی‌شود و انتقال زیپ بین ورکرها تک‌اجرا شد. دانلود سرور هم بودجهٔ کلی ۳۰ثانیه‌ای ندارد و retry/resume دارد.
- **DoH/DoT**: تشخیص ادمین کامل شد (وضعیت listener و رکورد فایروال نود در هر دو پنل) و DoT سرور با هاست هم‌سطح شد؛ ready دروغین ساخته نمی‌شود.
- **امنیت و پول**: جعل امضای Ed25519 با کلید small-order بسته شد، تمدید همگانی وب محافظ تکرار گرفت و سقف روز دارد، کرش رقم یونیکد و race تریال و offset صفحه‌بندی اصلاح شدند.
- دستور نصب نود همان قبلی است و عوض نشده؛ پنل را آپدیت کنید و نود را از داخل پنل به‌روز کنید.

v1.2.3: host update zip download no longer inherits the connect budget as its body socket timeout (60s body silence, stall-then-flood survives, cross-worker single-flight transfer); server download drops the global 30s client timeout and gains retry/resume; DoH/DoT admin diagnostics completed in both panels and Go DoT rescue parity; Ed25519 small-order signature forgery closed; web bulk extend is replay-safe with a day cap; Unicode-digit crashes, trial races and API pagination offset fixed. The node install command is unchanged.

# RMD PANEL v1.2.2

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.2.2

- **آپدیت پنل هاست**: گرفتن اطلاعات نسخه دیگر گیت اجباری قبل از دانلود زیپ نیست؛ وضعیت کش‌شدهٔ کامل مستقیم سراغ زیپ می‌رود، موفقیت بدون چک‌سام دیگر کش سالم را خراب نمی‌کند و اتصال دانلود IPv4-first با سقف هر IP و ریدایرکت فقط روی هاست‌های گیت‌هاب است.
- **DoT**: وقتی کنترل هم‌پورت هم از هاست پنل جواب نمی‌دهد، پنل ثابت کرده نمی‌تواند راستی‌آزمایی کند و رکورد عمومی با quorum بررسی می‌شود؛ refused کنار کنترل سالم همچنان قطعی است و ready دروغین ساخته نمی‌شود.
- **بازی‌ها**: سیل DNS دیگر بودجهٔ پذیرش را از رله‌های برقرار نمی‌گیرد و اتصال سالم بازی را قطع نمی‌کند.
- **نماینده**: تمدید همگانی از سقف مدت پنل رد نمی‌شود و کاربر دستی غیرفعال‌شده را زنده نمی‌کند.
- **مینی‌اپ**: گرفتن هم‌زمان تست رایگان پاسخ کنترل‌شده می‌دهد، نه خطای خام.
- دستور نصب نود همان قبلی است و عوض نشده؛ پنل را آپدیت کنید و نود را از داخل پنل به‌روز کنید.

v1.2.2: host update metadata is no longer a hard gate before the zip download, checksum-less discovery is a failure, update transport is IPv4-first with per-IP caps and a redirect allowlist; DoT refused beside a failed same-port control enters the public-record rescue (healthy control stays definite); DNS floods no longer sever established game relays; reseller bulk renewal respects the panel term cap and manual disable; mini-app trial races answer controlled. The node install command is unchanged.

# RMD PANEL v1.0.94

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.0.94

- **هشدار خرابی ufw روی نود ریشه‌ای اصلاح شد**: یونیت helper نود مسیر `/run/ufw.lock` را در ReadWritePaths نداشت و با ProtectSystem=strict هر فراخوانی ufw با «read-only file system» شکست می‌خورد؛ حالا مسیر قفل ufw هم writable است و علت دقیق با قدم بعدی گزارش می‌شود. نود را از داخل پنل آپدیت یا نصب مجدد کنید تا یونیت تازه ساخته شود.
- **fallback تست بیرونی DoH روی 8443 برگشت**: نبود کنترل هم‌پورت معتبر روی 8443 دیگر fallback آی‌پی عمومی تأییدشدهٔ نود در حالت split-horizon را خاموش نمی‌کند؛ موفقیت fallback همچنان «تأیید بیرونی نشده» است و ready دروغین ساخته نمی‌شود.
- **عقب‌ماندن نسخهٔ تنظیمات نود**: نودی که نسخهٔ اعمال‌شده‌اش از پنل عقب است همیشه snapshot کامل می‌گیرد، نه پاسخ «بدون تغییر» با شمارهٔ نسخهٔ تازه.
- دستور نصب نود همان قبلی است و عوض نشده؛ پنل را آپدیت کنید و نود را از داخل پنل به‌روز کنید.

v1.0.94: the node helper unit now includes /run/ufw.lock in ReadWritePaths, so ufw no longer fails with "read-only file system" under ProtectSystem=strict (update/reinstall the node from the panel to rebuild the unit). The DoH 8443 split-horizon fallback to the node's verified public IP is restored (no valid same-port control on 8443 never disabled it; fallback success stays unverified, no fake ready). A node whose applied config version lags the panel always receives the full snapshot instead of an "unchanged" stub carrying the new version number. The node install command is unchanged.

# RMD PANEL v1.0.93

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.0.93

- **دور چهلم ممیزی — ready دروغین DoH/DoT بسته شد**: «از این پنل قابل راستی‌آزمایی نیست» (inconclusive) دیگر ready نمی‌سازد و hostname/DoH URL تأییدشده تحویل نمی‌دهد؛ نام تنظیم‌شده با برچسب «تأیید بیرونی نشده» دیده می‌شود. کنترل DoH روی 8443 که endpoint واقعی نداشت حذف شد (کنترل فقط روی 443 معتبر است) و موفقیت از مسیر fallback آی‌پی نود هم دیگر «verified» نیست، چون رکورد عمومی hostname ثابت نشده است. پاسخ HTTP 401 هم موفقیت DoH حساب نمی‌شود.
- **ربات فروش**: ادمین اضافه دیگر از مسیر صفحهٔ کاربر نمی‌تواند پنل نماینده را خاموش کند و حالت فروش/توقف و روزهای تست فقط دست ادمین اصلی است؛ رسید متنی اصلاح‌شده dedupe را دور نمی‌زند و یک رسید دو سفارش را تأمین نمی‌کند؛ سفارش تمدید اشتراک دیگری از همان ساخت سفارش رد می‌شود، نه بعد از پرداخت.
- **فایروال نود**: قانون LIMIT و ALLOW محدود به منبع در ufw دیگر ensure را فریب نمی‌دهند.
- دستور نصب نود همان قبلی است و عوض نشده؛ پنل را آپدیت کنید و نود را از داخل پنل به‌روز کنید.

v1.0.93: round 40 audit — inconclusive external verification no longer mints DoH/DoT ready or a verified hostname/URL (configured values stay labelled unverified), the invalid DoH control on 8443 is gone (control only on 443), fallback-IP success is unverified, and HTTP 401 is not DoH success. Extra bot admins can no longer disable reseller panels via the user page or change sell mode/pause/trial settings; corrected text receipts cannot bypass dedupe; renewing another buyer's subscription is refused at order creation. ufw LIMIT and source-limited ALLOW no longer fool firewall ensure. The node install command is unchanged.

# RMD PANEL v1.0.92

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.0.92

- **hostname دیگر بی‌دلیل «—» نمی‌ماند و ready دروغین هم ساخته نمی‌شود**: وقتی تست داخلی نود تازه و سالم و گواهی معتبر است ولی مسیر خروجی هاست پنل به نود (فایروال خروجی مثل CSF/Imunify360 یا ACL ارائه‌دهنده روی TCP 853/8443) تأیید بیرونی را می‌بندد، نام میزبان و آدرس DoH تنظیم‌شده با برچسب روشن «تأیید بیرونی نشده — ready نیست» به مدیر و خریدار نشان داده می‌شود و گیر دقیق گفته می‌شود؛ فیلدهای تأییدشده و وضعیت ready فقط با تأیید بیرونی پر می‌شوند. تک‌DNS با خانهٔ دوم خالی سر جایش است.
- **دانلود آپدیت پنل هاست مقاوم شد**: قطع EOF/RemoteDisconnected وسط دانلود زیپ رسمی دیگر مشتری را روی نسخهٔ قدیمی گیر نمی‌اندازد؛ دانلود با retry و backoff، ادامه با Range معتبر (resume)، تشخیص بدن ناقص، آینه‌های رسمی GitHub (asset، آدرس tagged و latest/download) و پین SHA256 انجام می‌شود و پیام خطا تعداد تلاش، علت و حجم دریافت‌شده را دقیق می‌گوید و تصریح می‌کند چیزی تغییر نکرده است.
- **backfill رمز ثبت IP بدون app دیگر traceback نمی‌دهد**: مسیر آفلاین/ریستور بدون زمینهٔ کلید، تمیز skip می‌شود و بوت بعدی با app واقعی آن را کامل می‌کند؛ هیچ سکرتی با کلید حدسی ساخته نمی‌شود.
- **دور سی‌وهفتم ممیزی**: XSS ذخیره‌شدهٔ تم از راه `</style>` داخل رشته/کامنت CSS در هر دو پنل بسته شد؛ دکمهٔ مردهٔ تأیید تمدید خودکار ربات سرور زنده شد؛ نماینده دیگر نمی‌تواند به نماینده‌های دیگر پیام همگانی بفرستد؛ گیت تیکت/کیف پول در مینی‌اپ سرور اعمال شد؛ تمدید همگانی اشتراک کاربر مسدود را زنده نمی‌کند؛ پاسخ REST تیکت هاست تیکت بسته را دوباره ارسال یا زنده نمی‌کند.
- **رابط کاربری دور ۳۸**: گروه فعال بخش ربات فروش در سایدبار سرور خودکار باز می‌شود، لوگوی هدر موبایل از سر راه جست‌وجو در گوشی ۳۲۰ پیکسلی کنار رفت، اعداد جدول و آمار tabular شدند، پس‌زمینهٔ تم روشن/تیره یکدست شد، safe-area در drawer موبایل و صفحهٔ اشتراک رعایت می‌شود و اسکرول افقی صفحهٔ اشتراک بسته شد؛ سایدبار هاست id ثابت گرفت.
- دستور نصب نود همان قبلی است و عوض نشده؛ پنل را آپدیت کنید و نود را از داخل پنل به‌روز کنید.

v1.0.92: the Private DNS hostname no longer blanks to "—" without a reason and no fake ready is minted — when the node's fresh internal probe is healthy with a valid certificate but the panel host's outbound path (CSF/Imunify360/provider egress ACL on TCP 853/8443) blocks external verification, the configured hostname/DoH URL is shown to admin and buyer explicitly labelled unverified/not-ready with the exact fault, while verified fields and ready still require the external verdict; single DNS with an empty second field is unchanged. Host-panel update downloads survive EOF/RemoteDisconnected drops with retry/backoff, validated Range resume, truncation detection, official GitHub candidate URLs and a SHA256 pin, and exact failure diagnostics. Reg-password backfill without an app context skips cleanly instead of tracebacking per user. Round 37 audit: stored theme XSS via `</style>` in CSS strings/comments closed in both panels, dead auto-renew confirm button fixed, reseller-to-resellers broadcast leak closed, mini-app ticket/wallet feature gates enforced, bulk renewal no longer resurrects blocked buyers, and host REST ticket reply no longer re-sends or resurrects closed tickets. Round 38 UI: the active sales-bot group auto-opens in the server sidebar, the mobile header logo no longer crowds Search on 320px phones, table/statistic numerals are tabular, light/dark body backgrounds are unified, safe-area insets are respected in the mobile drawer and subscription page, horizontal scroll on the subscription page is clipped, and the host sidebar has a static id. The node install command is unchanged.

# RMD PANEL v1.0.91

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.0.91

- **قفل کهنهٔ آپدیت پنل هاست دیگر مشتری را گیر نمی‌اندازد**: قفل آپدیت به lease پیشرفت تبدیل شد؛ holder گیرکرده یا هاپ اول از نسخهٔ قدیمی با شاهد journal و کهنگی اثبات‌شده کنار می‌رود، holder قدیمی در مرز بعدی متوقف می‌شود و برگشت امن سر جایش است. Restart دستی برای آزادکردن قفل لازم نیست.
- **ready دروغین DoH/DoT بسته شد**: وقتی تست بیرونی پنل روی پورت نود refused/timeout می‌گیرد ولی کنترل هم‌پورت سالم است، وضعیت قطعی «آماده نیست» با قدم‌های دقیق فایروال و listener است، نه «نامشخص» و آمادهٔ نمایشی. hostname گواهی دستی و claim قدیمی نود هم دیگر listenerهای 853/8443 را deferred و hostname اشتراک را خالی نگه نمی‌دارند و علت bind/defer به مدیر می‌رسد.
- **پاپ‌آپ تست اتصال DNS دیده می‌شود**: نتیجهٔ تست دیگر داخل تب مخفی نمی‌ماند و صفحه روی تب DNS فرود می‌آید تا پاپ‌آپ و نتیجهٔ inline هر دو دیده شوند.
- دستور نصب نود همان قبلی است و عوض نشده؛ پنل را آپدیت کنید و نود را از داخل پنل به‌روز کنید.

v1.0.91: stale host-panel update locks no longer strand customers — the update lock is a progress lease with proven-stale takeover, fencing of the old holder and safe rollback, including the first hop from old versions. False DoH/DoT ready is closed: a refused/timed-out external probe with a healthy same-port control is definite not-ready with exact listener/firewall next steps in both panels; manual-certificate hostnames and stale node claims no longer defer the 853/8443 listeners or blank the subscription hostname, and bind/defer reasons reach the admin. The DNS connection-test result popup is visible again instead of hiding inside an inactive tab. The node install command is unchanged.

# RMD PANEL v1.0.90

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.0.90

- **آپدیت پنل هاست بدون Restart دستی کامل می‌شود**: wrapper هات‌ریلود نسخهٔ تازه را داخل همان worker بالا می‌آورد حتی اگر هاست تریگر ری‌استارت را نادیده بگیرد؛ apply در پس‌زمینه اجرا می‌شود و زیر تایم‌اوت هاست 503 نمی‌دهد؛ سلامت با سرو نسخهٔ هدف یا پروب fingerprint‌دار اثبات می‌شود و در غیر این صورت برگشت امن انجام می‌شود. نکته: هاپ اول از نسخه‌های قدیمی ممکن است هنوز یک Restart دستی بخواهد؛ از وقتی نسخهٔ تازه بالا بیاید آپدیت‌های بعدی خودکارند.
- **DoT/DoH واقعاً بالا می‌آیند**: ثبت hostname بدون seq صدور، گم‌شدن acmeDomain و خالی‌بودن acme_status دیگر listenerهای 853/8443 را برای همیشه deferred نمی‌گذارند؛ دلیل دقیق آماده‌نبودن به مدیر گزارش می‌شود و هندشیک کند DoT روی شبکهٔ پرتلفات بریده نمی‌شود.
- **اتصال راحت‌تر کاربر**: پیام ثبت IP قدم بعدی و زمان اعمال روی نود را می‌گوید و IPهای IPv4-mapped درست شناخته می‌شوند؛ تک‌DNS با خانهٔ دوم خالی سر جایش است.
- **یکدست‌سازی هاست و سرور**: دکمه‌های گمشدهٔ پنل ربات، فیلدهای کامل ساخت کلاینت در سرور و نوشتن gateway/node در API عمومی هر دو پنل با اسکوپ nodes:write آمد؛ چند راه دور زدن اعتبارسنجی نماینده بسته شد.
- دستور نصب نود همان قبلی است و عوض نشده؛ پنل را آپدیت کنید و نود را از داخل پنل به‌روز کنید.

v1.0.90: host panel updates complete without a manual cPanel Restart (hot-reload wrapper, background apply, health proof by serving the target version or a fingerprinted probe, safe rollback; the first hop from old versions may still need one manual Restart). DoT/DoH listeners self-heal from hostname-without-issuance-seq, lost acmeDomain and empty acme_status states, report the exact not-ready reason to the admin, and tolerate slow DoT handshakes. Easier user connection: IP-register message states the next step and node apply time, IPv4-mapped addresses are canonicalized, single DNS with an empty second field is unchanged. Host/server parity: missing sales-bot panel buttons, full client-create fields on the server, and gateway/node writes in both public APIs under nodes:write. The node install command is unchanged.

# RMD PANEL v1.0.89

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.0.89

- **آپدیت پنل هاست دیگر Restart دستی در cPanel نمی‌خواهد**: ری‌استارت و اثبات سلامت نسخهٔ تازه خودکار انجام می‌شود (تریگر LiteSpeed و Passenger، پروب سلامت خود پنل و recycle خودکار worker در صورت نیاز) و اگر سلامت اثبات نشود برگشت خودکار امن انجام می‌شود.
- **DoH/DoT با تک‌نقطه‌دید پنل نود سالم را خراب اعلام نمی‌کند**: شکست مسیر پنل تا نود و split-horizon resolver هاست «نامشخص» با هشدار صریح و قدم بعدی روشن است؛ ready بر پایهٔ تست داخلی تازهٔ خود نود اعلام می‌شود، نه ادعای بررسی بیرونی موفق. خطای گواهی/TLS/پاسخ نامعتبر همچنان قطعی است.
- **یکدست‌سازی هاست و سرور**: سقف دستگاه فرم مستر سرور، تغییر رمز و لوگوی نماینده، شارژ کیف پول توسط نماینده، تم‌های مجاز و ایمپورت تم نماینده، تأیید واقعی دامنه و دامنهٔ ورود نماینده، پنل وب ربات نماینده و سطح API عمومی در پنل سرور کامل‌تر شد.
- **دور سی‌وچهارم ممیزی**: بنر هشدار خطای چک آپدیت روی داشبورد هاست، تست بار هم‌زمان heartbeat و ربات و periodic بدون 503، و اصلاح طبقه‌بندی probe در هر دو پنل.
- دستور نصب نود همان قبلی است و عوض نشده؛ پنل را آپدیت کنید و نود را از داخل پنل به‌روز کنید.

v1.0.89: host panel updates restart and prove health automatically (no manual cPanel Restart), with safe automatic rollback. External DoH/DoT probing no longer condemns a healthy node from the panel's single vantage point: panel-to-node path failures and split-horizon resolver answers are inconclusive with an explicit warning and next step, ready rests on the node's fresh internal probe, and certificate/TLS/invalid answers stay definite. Server/host parity: master device cap, reseller password and logo, reseller wallet charging, reseller theme import/allowlist, real domain verification and reseller login domain, reseller sales-bot web panel, and a wider public API. Round 34 audit: update-check failure banner on the host dashboard and a simultaneous heartbeat/bot/periodic load test with no 503. The node install command is unchanged.

# RMD PANEL v1.0.78

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.0.78

- **probe خارجی DoH/DoT دقیق‌تر و صادقانه‌تر شد**: «نامشخص» فقط وقتی است که خطای نود و کنترل هر دو در سطح اتصال شبکه باشند؛ خطای گواهی، TLS، HTTP، DNS یا resolve نشدن دیگر پشت inconclusive پنهان نمی‌شود. نود تازه‌ساخته روی هاست هم از همان اول probe خارجی می‌گیرد، خطای resolve ثبت و گزارش می‌شود، و تغییر hostname، پورت یا روشن/خاموش‌کردن verdict قبلی را صفر می‌کند تا ready کهنه نماند.
- **راهنمای Private DNS و پورت 853**: اگر شبکه یا اپراتور پورت 853 را بسته باشد Private DNS اندروید کار نمی‌کند؛ راهنما صریح می‌گوید روی Automatic برگردید و از DNS ساده یا DoH استفاده کنید. probe داخلی نود برای DoT و DoH بودجهٔ زمانی جدا دارد و تغییر hostname verdict قبلی را باطل می‌کند.
- **دور بیست‌وهشتم ممیزی**: probe خارجی فقط برای نود تأییدشده و فعال و فقط transport روشن اجرا می‌شود، کنترل DoT روی پورت واقعی نود است، و override دستی DoH با IP خصوصی یا نام LAN رد می‌شود.
- دستور نصب نود همان قبلی است و عوض نشده؛ پنل را آپدیت کنید و نود را از داخل پنل به‌روز کنید.

v1.0.78: external DoH/DoT probing is conclusive for TLS/HTTP/DNS/resolve failures and inconclusive only for network-connect failures on both node and control; fresh host nodes get external probes from the start, resolve errors are recorded, and hostname/port/toggle changes reset stale verdicts. The Private DNS guide now states plainly that a network blocking TCP 853 breaks Android Private DNS and to fall back to plain DNS or DoH. Round 28 audit: external probes run only for approved active nodes and enabled transports, the DoT control uses the node's real port, and manual DoH overrides with private/LAN addresses are rejected. The node install command is unchanged.

# RMD PANEL v1.0.77

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.0.77

- **DoH روی هاست اشتراکی دیگر ready دروغینِ آماده‌نیست نمی‌گیرد و DoT نوسان نمی‌کند**: probe خارجی پنل برای DoH هم مثل DoT کنترل هم‌پورت دارد؛ اگر خروجی TCP 8443 هاست پنل بسته باشد و کنترل سالم شناخته‌شده هم نیاید، نتیجه «نامشخص» با هشدار صریح است و ready بر پایهٔ probe تازهٔ خود نود اعلام می‌شود. reconcile نود هر ۳۰ ثانیه دیگر probe سالم listenerها را باطل نمی‌کند، نتیجهٔ probe خارجی از زمان پایان سنجیده می‌شود و هر بخش probe بودجهٔ زمانی جدا دارد.
- **دور بیست‌وهفتم ممیزی**: override دستی DoH دیگر URL مستقیمِ probe‌شده و سالم را کنار نمی‌زند؛ سقف و حذف تکراری آدرس‌های SNI relay؛ retry یک‌دقیقه‌ای فایروال ناموفق، `--wait` برای iptables، بودجهٔ جدا برای دستورهای فایروال و تشخیص قانون nft با counter/set؛ و فلیک مرز زمانی تست TOTP اصلاح شدند.
- دستور نصب نود همان قبلی است و عوض نشده؛ پنل را آپدیت کنید و نود را از داخل پنل به‌روز کنید.

v1.0.77: panel external DoH probing now has the same same-port control as DoT, so blocked shared-host egress on TCP 8443 reads inconclusive with an explicit warning instead of false not-ready forever, and the 30s node reconcile no longer invalidates a healthy transport probe (the live DoT ready flap). External probe results are stamped at completion with per-leg time budgets. Round 27 audit: unprobed manual DoH overrides no longer replace a probe-proven direct URL, SNI relay address scan/dial caps with dedup, one-minute failed-firewall retry with iptables --wait, per-command firewall budgets and nft counter/set rule recognition, and the TOTP step-boundary test flake. The node install command is unchanged.

# RMD PANEL v1.0.76

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.0.76

- **probe خارجی DoT روی هاست اشتراکی دیگر ready را برای همیشه نمی‌بندد**: خروجی TCP 853 هاست پنل معمولاً بسته است و probe خارجی با EOF می‌افتاد، درحالی‌که DoH کوئری واقعی جواب می‌داد و مشتری وصل می‌شد. حالا وقتی probe نود می‌افتد، یک probe کنترلی به endpoint سالم شناخته‌شدهٔ DoT زده می‌شود؛ اگر کنترل هم افتاد، نتیجه «نامشخص» است و ready بر پایهٔ probe تازهٔ خود نود با هشدار صریح اعلام می‌شود. اگر کنترل موفق و نود ناموفق بود، گیت مثل قبل می‌ماند. خطای هر transport جدا نشان داده می‌شود (دیگر وضعیت DoH خطای DoT را نقل نمی‌کند) و همهٔ IPهای تأییدشدهٔ hostname امتحان می‌شوند.
- **دور بیست‌وششم ممیزی**: probe کهنه بعد از Stop/Start و خاموش/روشن و rebind با generation باطل و بلافاصله دوباره گرفته می‌شود؛ تازگی probe نود در هر دو پنل دوطرفه و بدون جعل با heartbeat تکراری شد؛ ready پنل سرور خاموش‌بودن transport در همان پنل و غیرفعال‌بودن گیت‌وی را هم می‌بیند؛ بازه‌های CGNAT و TEST-NET و رزرو در probe رد می‌شوند؛ SNI relay رکوردهای چندتکهٔ ClientHello را بازسازی می‌کند.
- دستور نصب نود همان قبلی است و عوض نشده؛ پنل را آپدیت کنید و نود را از داخل پنل به‌روز کنید.

v1.0.76: the panel-side external DoT probe no longer blocks ready forever on shared hosting, where outbound TCP 853 is commonly blocked (live case: DoH answered a real query from a phone while the panel DoT probe got EOF). A control probe to a known-healthy public DoT endpoint now distinguishes node-unreachable from panel-egress-blocked; the latter is inconclusive and ready rests on the node's fresh probe with an explicit warning, while a successful control keeps the gate. Per-transport probe errors are shown separately and every vetted hostname address is tried. Round 26 audit: probe generation invalidation across Stop/Start/toggle/rebind with immediate re-probe, two-sided probe freshness without heartbeat forgery in both panels, server-panel ready honoring per-panel transport disable and gateway disable, CGNAT/TEST-NET/reserved probe-address rejection, and multi-record ClientHello SNI reassembly. The node install command is unchanged.

# RMD PANEL v1.0.75

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.0.75

- **آمادهٔ DoT/DoH با probe خارجی پنل ثابت می‌شود**: probe خود نود می‌توانست با hairpin محلی فایروال ارائه‌دهنده را دور بزند. حالا هر دو پنل هاست و سرور بعد از heartbeat از بیرون با TLS، ALPN و کوئری واقعی DNS روی پورت‌های واقعی DoT/DoH تست می‌گیرند و ready فقط با probe تازهٔ موفق نود و پنل اعلام می‌شود. probe خارجی SSRF-safe است: IP غیرعمومی رد، اتصال به IP تأییدشده pin و redirect دنبال نمی‌شود.
- **دور بیست‌وپنجم ممیزی**: timeout فایروال، درج nftables در ابتدای زنجیرهٔ input و تشخیص قانون همان زنجیره، خطای ip6tables و ufw/firewalld غیرفعال صادقانه، به‌روزرسانی hostname بدون صدور تازه، پورت سفارشی DoT و توکن DoH در probe اصلاح شدند.
- دستور نصب نود همان قبلی است و عوض نشده؛ پنل را آپدیت کنید و نود را از داخل پنل به‌روز کنید.

v1.0.75: DoT/DoH ready now also requires a fresh panel-side external TLS+DNS probe in both host and server panels, because a node self-probe can hairpin locally and bypass a provider firewall. The external probe is SSRF-safe (non-public IPs refused, vetted IP pinned, redirects never followed) and uses the node's real DoT/DoH ports. Round 25 audit fixes firewall timeouts, nftables insert/chain matching, honest ip6tables/inactive-manager status, hostname adoption without re-issuance, and DoH-token probe handling. The node install command is unchanged.

# RMD PANEL v1.0.74

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.0.74

- **پورت‌های DoT/DoH با آپدیت یا نصب مجدد خودکار باز می‌شوند**: وقتی DoH/DoT فعال است، نصاب نود، آپدیت پنل‌محور و نصب مجدد با همان توکن یا توکن جدید فقط ورودی TCP 853 و 8443 را در فایروال خود سرور (ufw، firewalld، iptables یا nftables) امن و idempotent باز می‌کنند؛ هیچ flush، حذف قانون، تغییر سیاست پیش‌فرض، دست‌زدن به سرویس دیگر یا بازکردن پورت اضافه انجام نمی‌شود. نود قدیمی‌تر از 1.0.74 با همان دکمهٔ آپدیت پنل خودکار از نصب مجدد همان‌توکن به این نسخه می‌رسد. اگر ابزار فایروال یا دسترسی نبود، یا فایروال ابری ارائه‌دهنده پورت را بسته باشد، خطای روشن در پنل دیده می‌شود و آماده‌بودن فقط با probe عمومی موفق اعلام می‌شود.
- **دور بیست‌وچهارم ممیزی**: موجودی NaN پورتال نماینده، حالت روشن و خوانایی تم نماینده، برگشت تم به پیش‌فرض، رکورد خراب تم‌ها، تم خالی بعد از سانیتایز، هزینهٔ PAYG کاربر منقضی، پورت غیراستاندارد DoH در هر دو پنل، تایمینگ لاگین، نرمال‌سازی IP ثبت‌شده، تمدید پلن حذف‌شده، جای خالی ظرفیت فروش پنل، TTL سکرت قبلی وبهوک ربات نماینده، تمدید اشتراک مادام‌العمر و حجم، سقف کیف پول پنل در تأیید سفارش، گیت عضویت شارژ کیف پول مینی‌اپ و اعتبارسنجی عددی کلید API اصلاح شدند.
- دستور نصب نود همان قبلی است و عوض نشده؛ پنل را آپدیت کنید و نود را از داخل پنل به‌روز کنید.

v1.0.74: with DoH/DoT enabled, the node installer, panel-driven update and same/new-token reinstall now open exactly inbound TCP 853 and 8443 in the server firewall (ufw, firewalld, iptables or nftables), idempotently, with no flush, rule deletion, policy change, other-service or extra-port change. Nodes older than 1.0.74 bootstrap through the same panel update button via same-token reinstall. Missing tools/access or a provider cloud firewall surface an honest panel error, and ready still requires a successful public probe. Round 24 audit fixes cover reseller portal balance, light theme mode/readability, theme reset/corrupt/empty records, expired-user PAYG fees, non-standard DoH ports in both panels, login timing, bound-IP normalization, removed-plan renewal, panel sales free slots, reseller webhook secret TTL, lifetime/traffic renewal, panel wallet cap on order approval, mini-app wallet join gate and API-key numeric validation. The node install command is unchanged.

# RMD PANEL v1.0.73

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.0.73

- **آمادهٔ دروغین DoH/DoT بسته شد**: نود هر دقیقه hostname عمومی را با TLS و کوئری واقعی DNS روی 853 و 8443 تست می‌کند. پنل فقط با probe تازهٔ موفق آماده نشان می‌دهد؛ اگر فایروال یا ارائه‌دهنده پورت را بسته باشد خطای روشن و راه بررسی فایروال و رکورد A دیده می‌شود.
- **CPU نود واقعی شد**: درصد CPU از پروسس نود و quota آن خوانده می‌شود، نه کل هاست و همسایه‌ها؛ نمونه‌برداری پایدار شد و Go با GOMAXPROCS/GOMEMLIMIT متناسب سقف منابع اجرا می‌شود. بازسازی دوبارهٔ matcher در هر apply هم حذف شد.
- **دور بیست‌وسوم ممیزی**: کهنگی transports در heartbeat، کش تسویهٔ PAYG، اثبات مالکیت TXT، سوختن کوپن سفارش ناموفق، idempotency بین v1/v2، rebind listener اشتراک، برچسب آمادهٔ فرانت و overflow لاگ اصلاح شدند.
- دستور نصب نود همان قبلی است و عوض نشده؛ پنل را آپدیت کنید و نود را از داخل پنل به‌روز کنید.

v1.0.73: DoH/DoT ready now requires a fresh successful public-hostname TLS+DNS probe on 853/8443, with honest firewall/A-record errors instead of bound-socket false ready. Node CPU is process/quota based with stable sampling, Go resource limits match the unit quota, and duplicate matcher rebuilds are gone. Round 23 audit fixes stale transport reports, PAYG config-cache settlement, TXT ownership, coupon burn on failed panel orders, v1/v2 idempotency aliases, subscriber-listener rebind, frontend ready tags and log overflow. The node install command is unchanged.

# RMD PANEL v1.0.72

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.0.72

- **503 و database_busy heartbeat بسته شد**: پاسخ پنل Retry-After می‌دهد، نود با backoff دوباره تلاش می‌کند و خطای گذرای کهنه دیگر نود serving را برای همیشه ناسالم نشان نمی‌دهد. پیام قدیمی downgrade refused و directive آپدیت پاک‌نشده هم در هر دو پنل اصلاح شدند.
- **جفت DNS در همهٔ شبکه‌ها و دستگاه‌ها معتبر شد**: Secondary هرگز تکرار Primary، نود دیگر یا ریزالور عمومی نیست. اگر سرور نود IPv4 دوم واقعی داشته باشد و DNS روی آن سرویس بدهد، همان آدرس دوم همان نود Secondary می‌شود؛ اگر آدرس دوم واقعی وجود ندارد تحویل صادقانه تک‌آدرس است و راهنما می‌گوید فقط Primary وارد و خانهٔ دوم خالی گذاشته شود.
- **IP دستی زیرنماینده کامل شد**: نماینده هنگام ساخت کاربر IP دستی می‌گذارد، IP خصوصی داخلی روتر با خطای روشن رد می‌شود و سقف دستگاه و جداسازی نماینده‌ها حفظ می‌شود.
- **دور بیست‌ودوم ممیزی**: بای‌پس تم، atomicity بکاپ و broadcast، chunking ربات، وب‌هوک، CSV، فرانت، API، مینی‌اپ و چند مسیر پول و تحویل اصلاح و تست رگرسیون گرفتند.
- دستور نصب نود همان قبلی است و عوض نشده؛ پنل را آپدیت کنید و نود را از داخل پنل به‌روز کنید.

v1.0.72: heartbeat database_busy/503 now carries Retry-After with node backoff, and stale transient errors no longer keep a serving node unhealthy forever; stale downgrade/update directives are cleared in both panels. DNS pairs are valid on every network/device: Secondary is never a duplicate, another node, or a public resolver — it is a real second serving address of the same node when one exists, otherwise delivery is honestly single-address with clear guidance. Resellers can set manual IPs at client creation with private-router-IP rejection, device caps, and isolation. Round 22 audit fixes cover theme sanitization, backup/broadcast atomicity, bot chunking, webhooks, CSV, frontend, API, and mini-app paths. The node install command is unchanged.

# RMD PANEL v1.0.71

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.0.71

- **آپدیت نود چندپنلی از داخل پنل ممکن شد**: پیام بن‌بست «operator-managed» حذف شد. نود مشترک آپدیت رسمی و جدیدتر را با چک‌سام و rollback می‌پذیرد و دستور قدیمی‌ترِ پنل دیگر آپدیت جدیدتر را خراب نمی‌کند. نود مشترک قدیمی هم با همان دکمهٔ آپدیت پنل، از راه نصب مجدد با همان توکن به‌روز می‌شود؛ همهٔ پنل‌ها، کاربران، IPها، مصرف و زمان حفظ می‌شوند و دسترسی به سرور نود لازم نیست. بعد از آن صدور گواهی DoT/DoH و hostname اختصاصی از داخل پنل انجام می‌شود.
- **ثبت IP بدون رمز واقعاً بدون رمز شد**: وقتی مدیر این گزینه را روشن می‌کند، در صفحهٔ اشتراک، همهٔ تم‌ها، پورتال نود و مینی‌اپ هیچ فیلد یا متن رمز ثبت IP دیده نمی‌شود و ثبت IP من و IP دستی بدون رمز کار می‌کند؛ وقتی خاموش است رمز مثل قبل لازم است.
- **دور بیست‌ویکم ممیزی**: IPهای ثبت‌شدهٔ نود منطقی واقعاً روی نود اعمال می‌شوند، سقف تیکت مینی‌اپ، اعتبارسنجی restore بکاپ فروش، صفحه‌های viewer، دکمه‌های مستندات API در bind محلی، پرداخت درگاه مینی‌اپ هنگام تایم‌اوت، سشن مینی‌اپ هنگام خطای شبکه، وضعیت دامنهٔ مشترک نماینده، viewport تم سفارشی و صفحهٔ بازگشت درگاه، بن‌بست خطای درگاه ربات، IP دستی با ارقام فارسی و IPv6، فرم نمونهٔ ثبت IP، و شش باگ نود/DNS/DoH/DoT اصلاح و تست رگرسیون گرفتند.
- دستور نصب نود همان قبلی است و عوض نشده؛ پنل را آپدیت کنید و نود را از داخل پنل به‌روز کنید.

v1.0.71: multi-panel node updates work from inside the panel — the operator-managed dead end is gone, only newer official assets install with checksum and rollback, cross-panel updates are monotonic, and old shared nodes bootstrap through same-token reinstall preserving every panel, user, IP, usage and remaining time, so DoT/DoH certificate issuance then works without node-server access. Register-IP-without-password now truly hides every password field and mention on subscription pages, themes, the node portal and mini-apps while manual/current IP registration works password-free. Round 21 audit fixes cover logical-node registered IPs, mini-app ticket caps, sales backup-restore validation, viewer pages, local-bind API docs, mini-app gateway timeout and session handling, neutral-domain status, theme/gateway-return viewports, bot gateway-error recovery, Persian-digit and IPv6 manual IP, sample IP form, and six node/DNS/DoH/DoT bugs. The node install command is unchanged.

# RMD PANEL v1.0.70

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.0.70

- **مشکل زندهٔ نود چندپنلی بسته شد**: پیام بن‌بست DoH/DoT مشترک حذف شد؛ یک hostname و گواهی مشترک درگاه وجود دارد، پنل دیگر با همان hostname آن را می‌پذیرد، hostname متفاوت بدون خراب‌کردن DoT فعلی با مسیر واقعی رد می‌شود و یک پنل نمی‌تواند DoT پنل دیگر را خاموش کند.
- **CPU و heartbeat نود**: اندازه‌گیری CPU اشتباه و prune کامل last-seen از مسیر هر کوئری حذف شد؛ keep-alive کهنهٔ heartbeat و قفل‌های هاست که خودشان timeout می‌ساختند اصلاح شدند و نود آنلاین و serving بی‌جهت ناسالم نمی‌ماند.
- **hostname جدا برای DoT نماینده**: ساب‌دامین اشتراک با hostname مخصوص Private DNS قاطی نمی‌شود؛ انتخاب همان دامنه قبل از هر تغییری با خطای فارسی روشن رد می‌شود و راهنمای رکورد A به IP همان نود و صدور گواهی روی نود در پنل هست.
- **وضعیت صادقانه**: DoH/DoT فقط با گواهی معتبر، listener واقعی و heartbeat تازه آماده گزارش می‌شود؛ تست اتصال DNS کوئری قدیمی را موفقیت تازه نشان نمی‌دهد و ثبت IP دستی موفقیت دروغین نمی‌سازد.
- **دور بیستم ممیزی**: تعارض IP نماینده، دوبار زدن پرداخت درگاه، تأیید هم‌زمان سفارش، reauth کلید API، Secondary DNS، نشت دامنهٔ مستر، سقف دستگاه، heartbeat و idempotency و چند مسیر پول و تحویل اصلاح و تست رگرسیون گرفتند.
- دستور نصب نود همان قبلی است و عوض نشده؛ پنل و نود از داخل پنل آپدیت شوند، نصب دوبارهٔ نود لازم نیست.

v1.0.70: multi-panel gateway DoH/DoT is no longer a dead end — one shared hostname/certificate, adoption by other panels, safe rejection of a different hostname, and union on/off so one panel cannot kill another panel's DoT. Node CPU mismeasurement, last-seen pruning on every query, stale heartbeat keep-alive and host lock timeouts are fixed. Reseller subscription subdomains are separated from the Private DNS hostname with clear validation and an A-record guide. DoH/DoT readiness, DNS connection test and manual IP registration no longer report false success. Round 20 audit fixes cover reseller IP conflicts, double gateway checkout, concurrent order approval, API-key reauth, Secondary DNS, master-domain leakage, device caps, heartbeat bounds and idempotency. The node install command is unchanged; update panel and node from inside the panel, no node reinstall.

# RMD PANEL v1.0.69

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.0.69

- **Private DNS اندروید کامل شد**: نام میزبان Private DNS با دکمهٔ کپی و وضعیت فعال و گواهی در پنل و صفحهٔ اشتراک هر دو پنل آمد؛ راهنمای دیتای سیم‌کارت و Wi-Fi جدا شد و تفاوت Private DNS و DNS Changer و DNS وای‌فای روشن است.
- **تست اتصال DNS**: صفحهٔ اشتراک ثبت IP فعلی، آماده‌بودن DoT/DoH و آخرین کوئری دیده‌شده از IP یا حساب کاربر را صادقانه نشان می‌دهد؛ ادعای عبور همهٔ ترافیک گوشی نمی‌کند.
- **گواهی DoT/DoH**: صدور و تمدید گواهی بدون ری‌استارت به پورت‌های 853 و 8443 می‌رسد و گواهی منقضی یا نام‌پوشاننده آماده گزارش نمی‌شود.
- **503 «پنل شلوغ است» ریشه‌ای کم شد**: بوت تکراری worker و claim دوره‌ای دیگر قفل نوشتن نمی‌گیرند و commitهای کوچک صف دائمی نمی‌سازند؛ تست بار با heartbeat و ربات و درخواست هم‌زمان بدون 503 پاس شد.
- دستور نصب نود همان قبلی است و عوض نشده؛ فقط پنل آپدیت شود، نصب دوبارهٔ نود لازم نیست.

v1.0.69: Android Private DNS hostname with copy and certificate/ready status in both panels and subscription pages, separate mobile-data and Wi-Fi guides, an honest DNS connection test based on the last query seen from the buyer IP/account, live certificate propagation to DoT 853 and DoH 8443 without restart, and a root-cause fix for repeated host-panel 503s under heartbeat/bot load. The node install command is unchanged; update the panel only, no node reinstall.

# RMD PANEL v1.0.68

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.0.68

- **IP دستی در لینک اشتراک**: کنار «ثبت IP من» فیلد «IP دستی» آمد تا کاربر IP ایران خودش را تایپ و ثبت کند؛ IP خصوصی و نامعتبر با خطای فارسی روشن رد می‌شود و سقف دستگاه و رمز یا حالت بدون رمز رعایت می‌شود.
- دستور نصب نود همان قبلی است و عوض نشده؛ فقط پنل آپدیت شود، نصب دوبارهٔ نود لازم نیست.

v1.0.68: manual IP entry on the subscription link, beside "Register my IP", so buyers can type their own IP; private/invalid IPs are refused with a clear message, device cap and password/no-password mode still apply. The node install command is unchanged; update the panel only, no node reinstall.

# RMD PANEL v1.0.67

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.0.67

- **503 فعال‌سازی تمپلیت ساب بسته شد**: فعال‌سازی تم زیر قفل نوشتن heartbeat و ربات دوباره تلاش می‌کند و موفق می‌شود.
- **نود ناسالم با HTTP 500 غیرJSON بسته شد**: پاسخ پنل به نود و API همیشه JSON معتبر است، حتی در خطای داخلی و قفل دیتابیس؛ heartbeat زیر قفل دوباره تلاش می‌کند.
- **تغییر نام کاربر**: نام فارسی و فاصله مجاز است، تغییر نام با حفظ اشتراک و IP و مصرف انجام می‌شود، خطا نویسهٔ نامعتبر را دقیق می‌گوید و فیلد خام داخلی در صفحهٔ خطا دیده نمی‌شود.
- دستور نصب نود همان قبلی است و عوض نشده؛ فقط پنل آپدیت شود، نصب دوبارهٔ نود لازم نیست.

v1.0.67: theme activation no longer 503s under the heartbeat/bot write lock (idempotent retry); panel answers to nodes/API are always valid JSON, even on internal errors and DB locks, and heartbeat retries under lock; usernames may be Persian with spaces, renames preserve subscription/IP/usage, validation names the invalid character, and raw internal field names never reach the error page. The node install command is unchanged; update the panel only, no node reinstall.

# RMD PANEL v1.0.66

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.0.66

- **پورت‌های نود شفاف شد**: پیام نصب دلیل هر پورت را می‌گوید — 53 DNS، 80 و 443 رلهٔ HTTP/SNI، 853 DoT، 8443 DoH، 5222 و 5223 چت بازی، 2099 و 8393 Riot — و نصاب فایروال را دست نمی‌زند و هیچ پورتی را خودش باز نمی‌کند؛ فقط bind می‌کند. برای فقط 53/80/443 گزینهٔ `--disable-extra-ports` هست.
- دستور نصب نود همان قبلی است و عوض نشده؛ فقط پنل آپدیت شود، نصب دوبارهٔ نود لازم نیست.

v1.0.66: node ports explained at install — 53 DNS, 80/443 HTTP/SNI relay, 853 DoT, 8443 DoH, 5222/5223 game chat, 2099/8393 Riot. The installer never touches the firewall or opens ports itself; it only binds. Use --disable-extra-ports for 53/80/443 only. The node install command is unchanged; update the panel only, no node reinstall.

# RMD PANEL v1.0.65

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.0.65

- **ثبت IP بدون رمز (اختیاری)**: در تنظیمات پنل مستر هر دو پنل گزینهٔ «ثبت IP بدون رمز» آمد؛ پیش‌فرض خاموش و امن است و وقتی مدیر روشنش کند مشتری از لینک اشتراک بدون رمز IP خودش را ثبت می‌کند. سقف دستگاه و مالکیت کاربر همچنان اعمال می‌شود.
- نماینده‌ها در هر دو پنل مثل مدیر برای کاربران خودشان از «کاربران ← ویرایش کاربر ← ثبت IP» IP ثبت، حذف و بازنشانی می‌کنند.
- دستور نصب نود همان قبلی است و عوض نشده؛ فقط پنل آپدیت شود، نصب دوبارهٔ نود لازم نیست.

v1.0.65: optional passwordless IP registration — a "Register IP without password" switch in master settings on both panels, off by default; when the admin turns it on, buyers register their IP from the subscription link with no password, with device cap and ownership still enforced. Resellers set, delete and reset client IPs exactly like the admin. The node install command is unchanged; update the panel only, no node reinstall.

# RMD PANEL v1.0.64

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.0.64

- **دور نوزدهم ممیزی** در هر چهار مسیر بسته شد: بک‌اند Go، پنل هاست و ربات و مینی‌اپ، فرانت و تم و پورتال، نصب و نود.
- **ثبت IP نماینده برای کلاینت**: نماینده در هر دو پنل از «کاربران ← ویرایش کاربر ← ثبت IP» IP مشتری را مستقیم ثبت، حذف یا با خالی‌کردن بازنشانی می‌کند و رمز ثبت IP را می‌بیند و کپی می‌کند؛ IP ثبت‌شده تا حذف دستی می‌ماند و انقضای روزانه ندارد. مشتری هم از لینک اشتراک روی دامنهٔ نماینده یا خنثی با رمز IP خودش را ثبت می‌کند.
- **امنیت و پول**: درصد کمیسیون نامعتبر دیگر پنل را بعد از ری‌استارت نمی‌خواباند؛ کال‌بک درگاه سفارش مستأجر دیگر را انتخاب نمی‌کند؛ کاربر مرده روی نود پیش‌فرض ساخته نمی‌شود و PAYG برایش پول نمی‌گیرد؛ تمدید از ربات همان لحظه به نود خارجی می‌رسد؛ تنظیمات ربات پورتال نماینده واقعاً اعمال می‌شود؛ عکس رسید بانکی از viewer و operator بسته شد و فایل کلید اسرار ناخوانا هرگز overwrite نمی‌شود.
- **موفقیت صادقانه**: شکست تحویل در پنل وب، کال‌بک درگاه، تأیید خودکار رسید و مینی‌اپ دیگر موفقیت اعلام نمی‌شود؛ شارژ Residesh از وب کارت و مبلغ دقیق را نشان می‌دهد و note آن در ربات escape می‌شود.
- **نصب و نود**: rotate کشته‌شده با timeout توکن باطل‌شده را برنمی‌گرداند؛ rollback نود pin چک‌سام را درست برمی‌گرداند؛ preflight پورت‌های نود پیش‌فرض و health موتور DNS/SNI قبل از اعلام موفقیت؛ rollback gateway فقط با اثبات موفقیت اعلام می‌شود.
- **فرانت و دسترسی‌پذیری**: تولتیپ و متن فعال و تم اشتراک خوانا شد، دراور موبایل هاست با کیبورد پیمایش نمی‌شود، سرریز برند و برچسب‌ها و کنتراست‌ها اصلاح و مسیر نقش‌ها بین دو پنل یکی شد.
- دستور نصب نود همان قبلی است و عوض نشده؛ فقط پنل آپدیت شود، نصب دوبارهٔ نود لازم نیست.

v1.0.64: nineteenth audit round closed across Go backend, host panel/bot/mini-app, frontend/themes/portal and installer/node. Invalid referral percent can no longer brick the panel on restart; gateway callbacks never pick another tenant's order; dead users on the default node are not created or billed; bot renewals reach external nodes immediately; reseller portal bot settings really apply; receipt photos are closed to viewer/operator and an unreadable secret key is never overwritten. Delivery failures are reported honestly in the web panel, gateway callback, auto-receipt and mini-app; Residesh web top-up shows the exact card and amount. Killed token rotation no longer restores a revoked token, node rollback restores the checksum pin, panel preflight/health covers the default node engine, and gateway rollback claims success only when proven. Tooltips, active text and subscription themes are readable, the host mobile drawer leaves the tab order when closed, brand/label overflow and contrast are fixed, and role paths match across both panels. The node install command is unchanged; update the panel only, no node reinstall.

# RMD PANEL v1.0.63

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.0.63

- **دو گزینهٔ توکن در خود اسکریپت نصب مجدد نود**: اجرای تعاملی `reinstall` اول دو گزینهٔ روشن نشان می‌دهد — «1) نصب مجدد با همان توکن قبلی» و «2) نصب مجدد با توکن جدید» — و خود کاربر انتخاب می‌کند؛ با همان دکمه و دستور فعلی ربات فروشنده کار می‌کند و فروشنده هیچ تغییری در رباتش لازم نیست بدهد. حالت غیرتعاملی ربات با `--yes` دقیقاً مثل قبل است: بدون `--new-token` همان توکن قبلی و با `--new-token` توکن جدید، بدون هیچ پرسشی. ورودی نامعتبر یا EOF نصب مجدد را قبل از هر تغییری متوقف می‌کند و نود قبلی سالم می‌ماند. در هر دو حالت هویت، اتصال، کاربران، IPها، مصرف، حجم، انقضا و زمان باقی‌مانده حفظ می‌شود؛ با توکن جدید credential قبلی باطل می‌شود و شکست وسط کار rollback کامل دارد.
- **یکدست‌سازی مسیر و نام پنل هاست و سرور**: ترتیب سایدبار هر دو یکی شد (مدیریت: نودها، کاربران، نماینده‌ها؛ پیکربندی: تنظیمات، سیاست‌ها، کوئری‌های زنده، راهنمای اتصال، تم‌های اشتراک، درگاه API، پنل تحت وب ربات) و برچسب‌های «لاگ‌ها/راهنما/API» هاست و «نود من» نماینده به همان نام‌های سرور («کوئری‌های زنده/راهنمای اتصال/درگاه API/نودها») رسید. دکمهٔ نصب مجدد در هر دو پنل دقیقاً یک مسیر و نام دارد — «نودها ← عملیات ← نصب مجدد نود» — و انتخاب «همان توکن قبلی (پیش‌فرض) / توکن جدید» در هر دو یک شکل است. تفاوت فقط فیزیکی ماند: موتور DNS و پورت‌ها روی هاست اشتراکی از راه نود، گواهی cPanel و آپدیت فایلی هاست در برابر باینری سرور.
- دستور نصب نود همان قبلی است و عوض نشده؛ فقط پنل آپدیت شود، نصب دوبارهٔ نود لازم نیست.

v1.0.63: interactive node reinstall now opens with two clear token choices inside the script itself — keep the previous token, or issue a new token — working with the seller bot's existing button and command, with no change needed in the bot. The non-interactive bot form with `--yes` is unchanged (previous token by default, new token with `--new-token`, no prompt). Invalid input or EOF stops before any change and leaves the old node intact. Identity, connection, users, IPs, usage, quota, expiry and remaining time are preserved in both modes; a new token revokes the old credential and mid-run failure rolls back completely. Host/server panel paths and names are unified: identical sidebar order (Management: Nodes, Users, Resellers; Configuration: Settings, Policies, Live queries, Connect guide, Subscription themes, API gateway, Bot web panel), identical labels, and the reinstall button sits at Nodes -> Actions -> Reinstall node with the same keep-token/new-token choice in both panels. Remaining differences are physical only (DNS engine/ports via node on shared hosting, cPanel certificate, file-based host update vs server binary). The node install command is unchanged; update the panel only, no node reinstall.

# RMD PANEL v1.0.62

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.0.62

- **دور هجدهم ممیزی** در هر چهار مسیر بسته شد: بک‌اند Go، پنل هاست، فرانت و نصب/نود.
- **ایمنی Secondary و IP نود در هر دو پنل**: Secondary فقط IP جایگزین همان نودِ در حال سرویس است یا تکرار Primary؛ IP مستر به مشتری نمایندهٔ نودشخصی نشت نمی‌کند و نود غیرفعال، تأییدنشده یا متعلق به نمایندهٔ دیگر هیچ DNSای تبلیغ نمی‌کند. IP خصوصی/LAN/CGNAT/loopback، هاست‌نیم و ریزالور عمومی در ساخت گیت‌وی، فرم راهنما و تحویل رد می‌شود؛ نود دوم مرده استفاده نمی‌شود و نود آنلاین/در حال سرویس ترجیح دارد. نمایندهٔ نودشخصی بدون نود در حال سرویس نمی‌تواند بفروشد؛ پولی جابه‌جا و سفارشی ساخته نمی‌شود.
- **افکت و ری‌اکشن بدون پیام تکراری**: تلاش دوبارهٔ بدون افکت فقط وقتی است که تلگرام خود افکت را صریح رد کند؛ تایم‌اوت، 429 و خطای شبکه هرگز پیام دوم نمی‌سازند. هر پنج بخش ری‌اکشن از دستور و کال‌بک درست نگاشت می‌شوند، دکمهٔ جابه‌جایی بخش‌ها مخفی نمی‌شود، دکمهٔ تست فقط وقتی تنظیم شده باشد می‌آید و کلیک قدیمی سشن خرید را نمی‌شکند.
- **ذخیرهٔ جزئی و متن‌های پیش‌فرض**: ذخیرهٔ متن پیش‌فرض آن را سفارشی نمی‌کند، خط وضعیت در متن سفارشی و پیش‌فرض می‌ماند و ذخیرهٔ جزئی متن‌ها، قابلیت‌ها و تب پرداخت بقیهٔ تنظیمات و درگاه‌ها را حفظ می‌کند. پیش‌نمایش چیدمان با ردیف‌های ثابت واقعی یکی است، بنر پیشنهادها یک بار می‌آید نه در هر صفحه‌بندی، کارت تحویل دکمهٔ کپی مرده ندارد و انتخاب‌گر افکت/ری‌اکشن در تم روشن و انگلیسی و جست‌وجو درست کار می‌کند؛ مینی‌اپ دکمهٔ کپی Primary و Secondary دارد.
- **بنچمارک و نصب/آپدیت نود**: بنچمارک با ساعت پنل سنجیده می‌شود تا اختلاف ساعت نود و پنل دستور تازه را منقضی یا دستور منقضی را تازه نکند و اسلات تا ذخیرهٔ وضعیت نگه داشته می‌شود. آرشیوهای قدیمی پیش از حذف در همهٔ مسیرها (حتی نود بدون python3) fsync می‌شوند؛ بودجهٔ زمانی helper آپدیت و نصب مجدد و پنجرهٔ عملیات، بدترین حالت و دم rollback را پوشش می‌دهد و توقف اول TERM است و بعد از مهلت KILL. کف منابع CPU/رم و سقف cgroup در preflight چک می‌شود، دانلود باینری پوشهٔ موقت قابل‌استفاده را انتخاب می‌کند و مهاجرت بدون `ss` بسته و امن می‌ایستد.
- دستور نصب نود همان قبلی است و عوض نشده؛ فقط پنل آپدیت شود، نصب دوبارهٔ نود لازم نیست.

v1.0.62: eighteenth audit round closed across all four paths — Go backend, host panel, frontend and installer/node. Secondary/IP safety in both panels: Secondary is only the serving node's alternate IP or a repeat of Primary; the master IP never leaks to own-node reseller clients, and disabled, unapproved or other-owner nodes advertise no DNS at all. Private/LAN/CGNAT/loopback addresses, hostnames and public resolvers are rejected at gateway creation, in guide forms and on delivery; a dead second node is never used and the online/serving node is preferred. An own-mode reseller with no serving node cannot sell — no money moves and no order is created. Effects/reactions without duplicates: the no-effect retry happens only on an explicit effect refusal from Telegram; timeouts, 429s and network errors never produce a second message. All five reaction sections map correctly from commands and callbacks, the section-switch button cannot be hidden, the trial button appears only when configured, and a stale click keeps the buy session. Partial saves and default texts: saving a default text does not customise it, the status line survives custom and default texts, and partial saves of texts, features and the pay tab preserve the rest, gateways included; the layout preview matches the real fixed rows, the offers banner shows once and not on pagination, the delivery card has no dead copy button, the effect/reaction picker works in light theme, English and search, and the mini-app carries Primary/Secondary copy buttons. Benchmark and node install/update: benchmark directives are judged on the panel clock so node/panel clock skew neither expires a fresh directive nor revives an expired one, and the slot is held across persist. Legacy archives are fsynced before deletion on every path (including nodes without python3); the update/reinstall helper time budgets and the operation window cover the worst case and the rollback tail, and stopping is TERM first, KILL only after the grace period. CPU/memory floors and cgroup caps are checked in preflight, binary downloads pick a usable temp directory, and migration without `ss` fails closed. The node install command is unchanged; update the panel only, no node reinstall.

# RMD PANEL v1.0.61

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.0.61

- **چیدمان دو بخشی ربات**: منوی اصلی ربات مستر دو بخش دارد — بخش اشتراک DNS (پیش‌فرض) و بخش خرید پنل نمایندگی — و جابه‌جایی بین بخش‌ها همان پیام را درجا ویرایش می‌کند. ربات نماینده فقط بخش اشتراک را می‌بیند؛ بدون بخش پنل، بدون دکمهٔ جابه‌جایی و بدون نشت برند مستر. در حالت فروش فقط‌پنل، بخش پنل پیش‌فرض است و در حالت فقط‌DNS دکمهٔ جابه‌جایی نیست. چیدمان ذخیره‌شدهٔ قدیمی (آیتم‌های مخفی، استایل دکمه‌ها و دکمه‌های سفارشی) حفظ می‌شود و کلیدهای ناشناختهٔ قدیمی منو را نمی‌شکنند. آموزش و پرسش‌های متداول هر بخش جدا و قابل تنظیم است.
- **افکت پیام و ری‌اکشن تلگرام**: کاتالوگ کامل ۱۲۲ افکت متحرک پیام تلگرام (۶ افکت رایگان برای همهٔ ربات‌ها و بقیه Premium) و هر ۷۳ ری‌اکشن مجاز Bot API، با انتخاب‌گر دسته‌بندی‌شده در پنل تحت وب ربات هر دو پنل و تنظیم جدا برای هر ربات (مستر و هر نماینده). پیش‌فرض منوی اصلی افکت آتش است؛ اگر تلگرام افکت Premium را برای ربات بدون Premium رد کند، همان پیام بدون افکت فرستاده می‌شود و هیچ پیامی گم نمی‌شود. شکست ری‌اکشن هم بی‌صدا رد می‌شود.
- **اصلاح Secondary DNS در هر دو پنل**: Secondary دیگر هرگز ریزالور عمومی (مثل 1.1.1.1 یا 8.8.8.8) نیست؛ اگر نود دوم باشد IP نود دوم و اگر فقط یک نود باشد تکرار IP همان نود است، تا با یک مکث Primary مسیر گیمینگ بی‌صدا دور زده نشود. این قانون در همهٔ سطح‌ها اعمال می‌شود: کارت تحویل، پورتال اشتراک و تم‌ها، ربات، مینی‌اپ، API، تنظیمات راهنمای نود/نماینده و مقادیر ذخیره‌شدهٔ قدیمی که هنگام خواندن و ذخیره خودکار اصلاح می‌شوند.
- دستور نصب نود همان قبلی است و عوض نشده؛ فقط پنل آپدیت شود، نصب دوبارهٔ نود لازم نیست.

v1.0.61: two-section bot menu — the master bot's main menu now has a DNS-subscription section (default) and a reseller-panel section, switching edits the same message in place; reseller bots only ever see the subscription section (no panel section, no switch button, no master-brand leak); panel-only shops default to the panel section and DNS-only mode has no switch. Stored legacy layouts keep their hidden items, button styles and custom buttons, and unknown legacy keys no longer break the menu; education/FAQ texts are per-section. Full Telegram message effects and reactions: the complete catalogue of 122 animated message effects (6 free for every bot, the rest Premium) and all 73 Bot API reactions, with a categorized picker in both panels' bot web panel and per-bot settings (master and each reseller); the main menu defaults to the fire effect, and if Telegram refuses a Premium effect for a non-Premium bot the same message is sent without an effect so nothing is ever lost; reaction failures are silent. Secondary DNS fix in both panels: Secondary is never a public resolver (1.1.1.1, 8.8.8.8, …) anymore — it is the second node's IP when there is one and a repeat of the first node's IP when there is not, so a primary hiccup can no longer silently bypass the gaming routing; enforced on the delivery card, subscription portal and themes, bot, mini-app, API, node/reseller guide settings, and stored legacy values corrected on read and on save. The node install command is unchanged; update the panel only, no node reinstall.

# RMD PANEL v1.0.60

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.0.60

- **دور هفدهم ممیزی** در هر چهار مسیر بسته شد: بک‌اند Go، پنل هاست، فرانت و نصب/نود (ازجمله تحویل و موجودی اولیهٔ PAYG، پیش‌نویس محصول، وضعیت صادقانهٔ نصب مجدد و آپدیت، اعتبارسنجی مبالغ و سقف فروش، قفل‌ها و idempotency، رسید و جوین اجباری مینی‌اپ، StartLimit و سقف زمانی helper آپدیت نود).
- **هم‌سطحی هاست/سرور**: پورتال نماینده، بنچمارک و آپدیت یک‌کلیکی نود به آخرین نسخه، تمدید دستی idempotent، ماندهٔ میکروی PAYG، پاک‌سازی متن خریدار، سقف وبهوک و چرخش کلید API، نصب مجدد/آپدیت نود غیرفعال، بکاپ قابل‌حمل با passphrase، درخت تنظیمات ۱۵ درگاه و صفحه‌بندی در هر دو پنل هم‌سطح شد.
- **بنچمارک آپ‌استریم نود**: از داخل هر دو پنل درخواست بنچمارک به نود می‌رود و تأخیرها فقط از گزارش نهایی خود نود نمایش داده می‌شوند؛ وضعیت‌های در انتظار/در حال اجرا/منقضی/نامعلوم عدد ساختگی نشان نمی‌دهند.
- **اصلاح 503 «پنل شلوغ است» هاست**: ریشه قفل نوشتن SQLite بود؛ تماس شبکه‌ای دیگر داخل تراکنش نوشتن نگه داشته نمی‌شود و ورود/داشبورد ادمین زیر قفل نوشتن سریع و 200 می‌ماند. نویسندهٔ واقعاً گیرکرده همچنان 503 صادقانه با Retry-After می‌گیرد.
- **متن خرید و حذف تعرفه**: صفحهٔ خرید ربات و مینی‌اپ در هر دو پنل متن راهنمای حرفه‌ای فارسی/انگلیسی گرفت و دکمهٔ «تعرفه» از همهٔ سطح‌ها (منو، کیبورد، چیدمان قابل‌تنظیم، کال‌بک و مینی‌اپ) کامل برداشته شد؛ چیدمان ذخیره‌شدهٔ قدیمی دارای آن بی‌صدا تمیز می‌شود و نمی‌شکند.
- دستور نصب نود همان قبلی است و عوض نشده؛ فقط پنل آپدیت شود، نصب دوبارهٔ نود لازم نیست.

v1.0.60: seventeenth audit round closed across Go backend, host panel, frontend and installer/node (PAYG initial balance and honest delivery, product drafts, honest reinstall/update status, amount and sales-cap validation, locks and idempotency, mini-app receipt and forced join, node update-helper StartLimit and timeout accounting). Host/server parity: reseller portal, node benchmark and one-click update-latest, idempotent manual renewal, PAYG micro-remainder carry, buyer-text scrub, webhook caps and API-key rotation, disabled-node reinstall/update, portable passphrase backup, the 15-gateway settings tree and pagination. Node upstream benchmark from both panels, with latencies shown only from the node's terminal report and no invented numbers for pending/running/expired/unknown. Host "panel busy" 503 fixed at the root (SQLite write lock held across network calls); admin login/dashboard stay fast under a write lock, and a genuinely stuck writer still gets an honest 503 with Retry-After. Professional fa/en buy-page copy in bot and mini-app on both panels, and the tariff button removed from every surface (menu, keyboard, customizable layout, callbacks, mini-app), with old stored layouts cleaned silently. The node install command is unchanged; update the panel only, no node reinstall.

# RMD PANEL v1.0.59

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.0.59

- **اصلاح فوری restore**: در نسخه 1.0.58 متغیر وضعیت سرویس در اسکریپت بازیابی روی دیکشنری ژورنال بازنویسی می‌شد و restore تولیدی با خطای «'str' object does not support item assignment» می‌ایستاد (تست تولیدی CI پیداش کرد؛ Quality Gate ریلیز آن تست را نداشت). اصلاح شد و تست تولیدی restore در CI سبز است. اگر روی 1.0.58 هستید برای بازیابی بکاپ حتماً به این نسخه آپدیت کنید.
- دستور نصب نود همان قبلی است و عوض نشده؛ فقط پنل آپدیت شود، نصب دوبارهٔ نود لازم نیست.

v1.0.59: urgent restore fix — in 1.0.58 the service-state variable in the restore script overwrote the journal dict and production restore failed; fixed, with the CI production-restore test green. Update before restoring a backup. The node install command is unchanged; update the panel only, no node reinstall.

# RMD PANEL v1.0.58

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.0.58

- **دور شانزدهم ممیزی** در هر چهار مسیر بسته شد.
- **پول و مدل دستی سرور**: reset/delete پیش از sync دیگر سقف حجم دستی را دور نمی‌زند؛ حذف/جابه‌جایی پنل وسط سفارش پنل تازه نمی‌سازد و پنل دیگر را تمدید نمی‌کند؛ reject پس از settle جزئی refund روی تمدید نشسته نمی‌دهد؛ تمدید دستی روی پنل غیرفعال و تبدیل مدل پیش از تکمیل پرداخت درست شد؛ انقضای مدت PAYG همان لحظه در کش نود و ایندکس اعمال می‌شود؛ تمدید دستی API عمومی idempotent شد؛ یکتایی آیدی تلگرام نماینده، فهرست نماینده‌ها بدون اسکن کامل، ایمپورت بکاپ با invariantهای دستی، baseline حجم اتمیک و وبهوک order.paid با مدل و سقف‌های محصول.
- **هاست**: کش نود پایان مدت/حجم دستی را همان heartbeat اعمال می‌کند؛ reset مصرف سقف دستی را دور نمی‌زند؛ بعد از پایان مدت PAYG شارژ ساعتی متوقف می‌شود؛ فروشگاه نماینده تمام‌شده دیگر نمی‌فروشد؛ سقف فروش تمدید پنل موجود را نمی‌بندد و تست رایگان سقف را رعایت می‌کند؛ خرید پنل غیرفعال‌شده آن را فعال نمی‌کند؛ تمدید کاربر از مدت پنل رد نمی‌شود؛ تبدیل مدل پایان مدت قبلی را نگه نمی‌دارد؛ شارژ همگانی با پنل دستی نمی‌خوابد؛ فرم مدت دستی و صفحه کیف پول دستی و سقف حجم دقیق شد.
- **فرانت**: کرش صفحه «پنل» با محصول موجود رفع شد و مدل محصول دقیقاً قرارداد بک‌اند شد؛ اعتبارسنجی فرم محصول آینه بک‌اند؛ ساخت/ویرایش نماینده و انقضای دستی درست؛ پیش‌نمایش و ذخیره صادقانه؛ پیش‌فرض‌های امن بدون نامحدود خودکار؛ متن دستی منقضی؛ عدد فارسی؛ CapInput و فوکوس و حذف با تأیید؛ موبایل بدون سرریز و مودال تحویل نماینده؛ reauth وبهوک و کلید API در فرانت.
- **نصب و نود**: مسیرهای رزروشده نمونه برای data_dir/join_code_file ممنوع؛ marker نصب تازه داده کامل را پاک نمی‌کند؛ operation guard fail-closed؛ trap برگشت rmd برای backup/پورت/دامنه؛ meta خراب staged update پارک می‌شود؛ ریشه legacy symlink رد می‌شود؛ gate مهاجرت v1 پیش از حذف؛ restore pin و journal و mask درست؛ ACME ماندگار؛ خواندن state سقف‌دار؛ grace کش ۷۲ ساعته؛ خطای apply آپدیت اصلاحی را نمی‌بلعد؛ guard آپدیت و مسیرهای سفارشی و preflight reinstall و جمع‌آوری موقت‌های یتیم.
- دستور نصب نود همان قبلی است و عوض نشده؛ فقط پنل آپدیت شود، نصب دوبارهٔ نود لازم نیست.

v1.0.58: sixteenth audit round closed across Go backend, host panel, frontend and installer/node: manual traffic-cap reset/delete bypass, panel order target pinning, partial-settle reject, disabled-panel renewal, model conversion atomicity, PAYG term expiry in node cache/index, idempotent public-API manual renewal, reseller Telegram-ID uniqueness, grouped reseller listing, backup-import manual invariants, atomic manual baseline, order.paid model/caps; host node-cache term/traffic boundary, PAYG accrual stop, exhausted reseller store, sales cap vs renewal/trial, disabled panel purchase, user renewal clamp, model conversion term clearing, bulk charge with manual panels, manual term form/wallet page, exact traffic caps; frontend panel-products crash and contract alignment, validation mirroring, honest preview/save, safe defaults, Persian numerals, CapInput/focus/mobile, webhook/API-key reauth UI; reserved node paths, fresh-install marker data safety, fail-closed operation guard, rmd interrupt traps, staged-update meta parking, legacy symlink roots, v1 migration gate, restore pin/journal, persistent ACME state, bounded state reads, 72h cache grace, corrective update directives, update guard, custom path containment, reinstall preflight, orphan sweep. The node install command is unchanged; update the panel only, no node reinstall.

# RMD PANEL v1.0.57

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.0.57

- **دو مدل پنل نمایندگی**: ساخت پنل داخل هر دو پنل و افزودن محصول پنل در ربات و پنل تحت وب ربات اول انتخاب نوع دارد — «Pay as you go» یا «دستی» — و هیچ‌کدام پیش‌فرض نیست؛ ادمین خودش انتخاب می‌کند. Pay as you go همان مدل قبلی ربات است (کیف پول پنل، هزینه ثابت + هر کاربر فعال). دستی مدت ثابت، سقف تعداد کاربر، سقف حجم ترافیک و قیمت ثابت دارد؛ بعد از تمام‌شدن مدت یا حجم، پنل و کاربرانش تا تمدید غیرفعال می‌شوند و داده پاک نمی‌شود. تمدید دستی همان پنل را تمدید می‌کند. خریدار نوع و سقف‌ها را قبل از خرید در ربات و مینی‌اپ می‌بیند و کارت تحویل هم نشانشان می‌دهد.
- **سقف کاربر فروش پنل**: هر محصول پنل کنار مدت، سقف تعداد کاربر دارد (۰ = نامحدود) و در هر دو مدل از همه مسیرها (پنل وب، API، ربات، مینی‌اپ، ایمپورت/بازیابی) enforce می‌شود؛ حذف کاربر جا باز می‌کند و تست رایگان همان ۱ روز و ۵ کاربر است.
- **باگ سقف حجم فرم بسته/پلن** اصلاح شد: پاک‌کردن حجم دیگر خودکار نامحدود نمی‌کند و عدد قبلی برنمی‌گردد؛ تایپ عدد سوییچ نامحدود را خاموش می‌کند و ذخیره حجم مشخص همان را ذخیره می‌کند.
- **دور پانزدهم ممیزی**: قفل تلاش reauth اصلی و وبهوک خروجی، شارژ پنل نماینده غیرفعال وسط settle، inbox وبهوک تلگرام، صف وبهوک پولی و شارژ همگانی و صفحه‌بندی تراکنش‌ها؛ PAYG گیت‌وی، لینک پرداخت مینی‌اپ، trial، آپدیت دروغین هاست، نشت برند روی دامنه نماینده و چند موفقیت دروغین؛ آپدیت staged نود زیر sandbox، قفل‌های امن، درخواست آپدیت کهنه، dry-run فقط‌خواندنی، reinstall غیرتعاملی و برخورد نام، restore و mask و probe و rollback دامنه و CLI و ACME و SAN؛ جدول و فوکوس و کنتراست و کوپن و لندینگ و مینی‌اپ‌ها.
- این نسخه اصلاح‌های دور چهاردهم و نصب مجدد ربات‌محور نود را هم دارد: `curl -fsSL https://github.com/RMDxRambod/RMD-Panel/releases/latest/download/install-rmd-node.sh | sudo bash -s -- reinstall --name <نام-نود> --yes` کاملاً غیرتعاملی است و هویت و داده و زمان باقی‌مانده را حفظ می‌کند. با `--new-token` در پایان همان دستور، توکن تازه صادر و قبلی باطل می‌شود، بدون تأیید دوباره و بدون تغییر تایم و داده؛ شکست صدور توکن، نود و توکن قبلی را سالم برمی‌گرداند.
- **پنج باگ مشتری واقعی** در هر دو پنل اصلاح شد: CSS تم صفحهٔ اشتراک دیگر متن خام بالای صفحه نیست و واقعاً اعمال می‌شود؛ رمز ثبت IP هنگام ساخت کاربر ساخته و در کارت تحویل کنار لینک دیده می‌شود و کاربران قدیمی بدون رمز خودکار رمز می‌گیرند؛ جوین اجباری کانال برای عضو واقعی تأیید می‌شود و خطای بررسی خریدار را قفل نمی‌کند و تنظیم کانال در پنل اعتبارسنجی می‌شود؛ رسید کارت‌به‌کارت همان لحظه در ربات و پنل دیده می‌شود و اعلان و دکمهٔ تأیید دارد؛ آدرس ورود تحویلی پنل تست و خرید مسیر واقعی ورود نماینده است و 404 نمی‌دهد.
- **دکمهٔ «نصب مجدد نود» داخل خود پنل** (هر دو پنل هاست و سرور، مدیریت نودها): صاحب نود با انتخاب «همان توکن قبلی» یا «توکن جدید» نصب مجدد را از همان پنل می‌زند و نیازی به ادیت ربات فروشنده یا دستور دستی نیست؛ فرمان با heartbeat به نود می‌رسد، نود خودش را روی سرورش از نو نصب می‌کند و وضعیت (در انتظار/در حال نصب مجدد/موفق/ناموفق/rollback) در پنل دیده می‌شود. در هر دو حالت هویت و اتصال و کاربران و IPها و مصرف و حجم و انقضا و تایم باقی‌مانده حفظ می‌شود و کد و تأیید تازه لازم نیست؛ شکست، نود و توکن قبلی را سالم برمی‌گرداند. نودهایی که با نصاب قدیمی نصب شده‌اند بعد از یک بار به‌روزرسانی با نصاب جدید این دکمه را می‌گیرند و تا آن وقت درخواستشان صادقانه منقضی/ناموفق نشان داده می‌شود.
- دستور نصب نود همان قبلی است و عوض نشده؛ فقط پنل آپدیت شود، نصب دوبارهٔ نود لازم نیست.

v1.0.57: two reseller-panel models — Pay as you go (unchanged wallet model) and Manual (fixed duration, user cap, traffic cap, fixed price; panel and its users disable after duration/traffic ends until renewal, data kept). Creating a panel in either panel and adding a panel product in the bot/bot web panel starts with a model choice and no default. Panel products carry a user cap beside duration, enforced on every path in both models; free trial stays 1 day / 5 users. The package traffic-cap field no longer snaps back to unlimited when cleared. Fifteenth audit round across backend, host, installer/node and UI, plus the fourteenth-round fixes and bot-driven node reinstall. Node reinstall is now also a button inside both panels (node management, owner only, same-token or new-token choice, heartbeat-delivered, live status with honest failure/rollback); nodes installed with an older installer gain it after one update with the new installer. The node install command is unchanged; update the panel only, no node reinstall.

# RMD PANEL v1.0.56

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.0.56

- **نصب مجدد نود ربات‌محور**: ربات فروشنده نود می‌تواند پشت دکمهٔ خریدار این دستور را روی سرور نود اجرا کند: `curl -fsSL https://github.com/RMDxRambod/RMD-Panel/releases/latest/download/install-rmd-node.sh | sudo bash -s -- reinstall --name <نام-نود> --yes` — کاملاً غیرتعاملی، دقیقاً همان نود، بدون لیست انتخابی و پرسش؛ هویت و اتصال و کاربران و IPها و مصرف و انقضا و حجم حفظ می‌شود، کد و تأیید تازه لازم نیست و زمان باقی‌مانده تغییر نمی‌کند؛ در شکست rollback خودکار و کنار سرویس‌های دیگر preflight پورت امن است.
- **دور چهاردهم — پول و نماینده سرور**: حذف نماینده زیر عملیات موازی زنده نمی‌شود؛ وبهوک درگاه نماینده scope درست دارد؛ پول خریدار با غیرفعال/حذف نماینده وسط پرداخت گیر نمی‌کند؛ trial نماینده سقف و مالکیت درست دارد؛ CRUD ادمین اضافی قفل شد؛ رویداد پول وبهوک گم نمی‌شود و بعد از commit می‌رود؛ idempotency نشست per-admin؛ broadcast صادقانه و قابل ادامه؛ محدودیت شارژ کیف پول همه مسیرها.
- **هاست**: فیلد خالی فرم واقعاً ذخیره می‌شود؛ دامنه اختصاصی فقط با TXT+CNAME+TLS فعال و لینک مرده ساخته نمی‌شود؛ session مینی‌اپ پیام صادقانه دارد؛ operator داده حساس نمی‌بیند؛ API نماینده و تم و sync تلگرام اتمیک‌تر شد؛ trial منقضی disabled قفل نمی‌کند؛ ادامه پرداخت سفارش pending مینی‌اپ؛ webhook خاموش/secret ناخوانا خطای صادقانه؛ restore sessionها را نمی‌اندازد؛ تغییر رمز و توکن نماینده reauth می‌خواهد؛ کلید API منقضی و ورودی عددی API اصلاح شد؛ مینی‌اپ هاست انگلیسی کامل شد.
- **نصب و نود**: قطع برق وسط staged update نود را قفل نمی‌کند؛ مارکر دامنه در backup/rollback/restore درست حمل می‌شود؛ مالکیت rollback دامنه حفظ می‌شود؛ نصب قدیمی loopback خودکار نجات پیدا می‌کند؛ reinstall با manifest/config خراب بازیابی می‌شود؛ اسنپ‌شات recovery بعد قطع برق حفظ می‌شود؛ rollback آپدیت WAL و فایل تازه را پاک می‌کند؛ پورت کاستوم نود در preflight و TLS حفظ می‌شود؛ uninstall پیش از حذف آرشیو می‌گیرد.
- **UI**: کنتراست تب پورتال و نئون تیره، بقایای فارسی پنل انگلیسی، رسید خالی مینی‌اپ، ARIA و کیبورد radiogroupها، لندینگ نماینده خنثی، راهنمای رمز ثبت پورتال و برند/شعار اصلاح شد.
- دستور نصب نود همان قبلی است و عوض نشده؛ فقط پنل آپدیت شود، نصب دوبارهٔ نود لازم نیست.

v1.0.56: fourteenth audit round plus bot-driven node reinstall (`reinstall --name <node> --yes`, fully non-interactive, exact node, identity/users/IPs/usage/expiry preserved, no new code or approval, automatic rollback, port preflight). Reseller deletion cannot resurrect under parallel PAYG/panel operations; reseller gateway webhook URLs carry scope; buyer money cannot strand when a reseller is disabled/deleted mid-payment; reseller trial caps and ownership; locked extra-admin CRUD; money webhook events never silently dropped and emitted after commit; per-admin session idempotency; honest resumable broadcast; wallet top-up limits everywhere; host blank form fields, custom domain verified only with TXT+CNAME+TLS, honest mini-app session expiry, operator masking, reseller API/theme/Telegram atomicity, disabled-trial conversion, mini-app continue-payment, honest webhook test/secret errors, restore keeps sessions, reseller reauth, expired API keys, bounded numeric API inputs, full English host mini-app; staged-update power-cut recovery, TLS marker in backup/rollback/restore, domain rollback ownership, legacy loopback rescue, reinstall manifest/config recovery, recovery snapshot preservation, journaled update rollback, custom node ports, archive-first uninstall; portal tab and dark-neon contrast, bilingual leftovers, mini-app receipt validation, ARIA/keyboard, neutral reseller landing, portal registration-password guide. The node install command is unchanged; update the panel only, no node reinstall.

# RMD PANEL v1.0.55

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.0.55

- **دور سیزدهم ممیزی — پول و امنیت سرور**: چرخش master API key از REST مثل داشبورد رمز فعلی و TOTP خود همان ادمین و قفل حدس می‌خواهد؛ پرداخت معتبر سفارش ردشدهٔ دستی به کیف پول خریدار برمی‌گردد؛ خرید/شارژ پنل غیرفعال پیش از حرکت پول رد و پنل trial پرداختی همان لحظه PAYG می‌شود؛ Idempotency ساخت کلاینت API عمومی و مینی‌اپ crash-atomic شد؛ تخفیف خرید اول با شارژ کیف پول نمی‌سوزد؛ تغییر قیمت PAYG اول با قیمت قدیم settle می‌شود؛ نرخ NOWPayments/Plisio زمان ساخت روی سفارش snapshot می‌شود؛ سرریز Days بزرگ بسته شد؛ حذف نماینده اتمیک و قابل retry شد؛ کلید read-only هم reauth می‌خواهد.
- **هاست**: پنجره replay initData مینی‌اپ بسته شد؛ scope مینی‌اپ به هاست مقید شد تا فروشگاه اصلی روی دامنه نماینده نیاید؛ viewer فرم مرده و شماره کارت کامل نمی‌بیند؛ خطای آپدیت/rollback با ظاهر خطا می‌آید؛ فیلدهای راهنمای اتصال نود واقعاً در تحویل اعمال می‌شوند؛ تغییر نام کاربری مدیر نشست را نمی‌اندازد؛ کد تخفیف ویرایش‌شده مبلغ کهنه نشان نمی‌دهد؛ موفقیت قطعی از خطای refresh جدا شد؛ labelها و دسترس‌پذیری مینی‌اپ اصلاح شد.
- **نصب و نود**: مالکیت پوشه نمونه نود و اجرای روت باینری قفل شد (symlink رد، نوشتن اتمیک)؛ مسیر ACME یکدست شد؛ نام نمونه و فیلدهای manifest اعتبارسنجی می‌شوند؛ دانلود installer از همان تگ ریلیز با checksum ثابت؛ صف helper آپدیت درخواست گم نمی‌کند؛ توقف ۴ دقیقه‌ای staged update رفع شد؛ race کانفیگ نود، rollback ناموفق staged، reboot وسط restore (mask ماندگار)، resolver خودترمیم و ده‌ها مورد کم‌متوسط اصلاح شد.
- **فرانت و خریدار**: شارژ پنل مینی‌اپ گارد مبلغ گرفت؛ کنتراست پورتال روشن و گرادیان دکمه و تم‌ها و برچسب وضعیت اصلاح شد؛ آیدی کانال واقعاً ذخیره می‌شود؛ تأیید همگانی مخاطب و تعداد و مجموع را نشان می‌دهد؛ کد هدیه سقف صفر روشن شد؛ برند فارسی نماینده، تب به‌روزرسانی فارسی، ستون انقضای نماینده، label سوییچ‌ها، LDAP با URL خالی، ارسال بکاپ آماده و ariaها اصلاح شدند.
- دستور نصب نود همان قبلی است و عوض نشده؛ فقط پنل آپدیت شود، نصب دوبارهٔ نود لازم نیست. نصب مجدد نود با `install-rmd-node.sh reinstall` همچنان با حفظ هویت و زمان باقی‌مانده کار می‌کند.

v1.0.55: thirteenth audit round. REST master-key rotation requires password plus the session admin's own TOTP with guess lockout; valid payment for a manually rejected order refunds to the wallet; disabled-panel purchase/charge refused before money moves and paid trial converts to PAYG instantly; public API client-create and mini-app idempotency crash-atomic; first-buy discount survives wallet top-up; PAYG price change settles at the old price first; NOWPayments/Plisio rate snapshotted at invoice creation; validity-days overflow cap; atomic retryable reseller deletion; read-only keys need reauth; host mini-app initData replay window closed, mini-app scope bound to host, viewer dead forms and card masking, honest update/rollback alerts, node guide fields actually delivered, username change keeps session, stale discount quote invalidated, success separated from refresh errors, label/accessibility fixes; node instance ownership and root binary execution locked, unified ACME path, manifest validation, tag-pinned installer downloads, lossless update-helper queue, staged-update stall/race/rollback fixes, restore mask across reboot, self-healing resolver; mini-app panel-charge guard, portal/theme contrast, channel_id save, broadcast/bulk confirmations with counts and totals, gift-code cap clarity, Persian reseller brand, LDAP empty-URL guard, backup-send readiness, ARIA fixes. The node install command is unchanged; update the panel only, no node reinstall.

# RMD PANEL v1.0.54

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.0.54

- **دور دوازدهم ممیزی — نصب و نود**: گارد operation نصب دستی بعد از شکست زودهنگام دیگر ۳۵ دقیقه نمی‌ماند؛ مسیر فاصله‌دار data_dir در systemd با escape درست معتبر شد و watcher آپدیت نود نمی‌میرد؛ بازنویسی meta در هر heartbeat انقضای ۷روزه staged update را بی‌اثر نمی‌کند و helper روت بی‌جهت بیدار نمی‌شود؛ جایگزینی placeholder تک‌عبوره شد؛ کاما/آکولاد در data_dir بی‌صدا بریده نمی‌شود؛ حذف اتصال tenants/acme را جا نمی‌گذارد؛ مارکر rollback مالکیت درست می‌گیرد؛ تمدید ACME بعد از Stop نمی‌نویسد و join می‌شود؛ سیل UDP ناشناس پیش از route سقف سراسری دارد؛ append اسنپ‌شات pre-restore اتمیک و commit-first شد؛ سقف حجم بکاپ پیش از کپی‌های RAM اعمال می‌شود؛ شکست saveState گارد rollback زنده را آزاد نمی‌کند؛ claim یتیم helper resume می‌شود؛ شکست storeAppliedConfig نود degraded و retryدار شد.
- **پول و امنیت**: NOWPayments وضعیت sending/partially_paid بدون مبلغ را قبول نمی‌کند؛ Rialit و زرین‌پال فقط از ref ذخیره‌شده verify می‌کنند؛ heartbeat نود کاربر حذف/غیرفعال را زنده نمی‌کند؛ PAYG با نود پیش‌فرض غیرفعال هزینه نمی‌سازد؛ isGlobalIP بازه‌های CGNAT و رزروشده را رد می‌کند؛ شناسه tx هر درگاه پیشوند و یکتایی per-method گرفت؛ settle پیش از toggle/edit/renew انجام می‌شود و خطایش عملیات را متوقف می‌کند؛ حذف کلاینت و پایان PAYG اتمیک شد؛ race broadcast و unregister اصلاح شد؛ شنونده HTTPS جایگزین و ACME سقف اتصال گرفت؛ rate-limit عمومی در برابر collision مقاوم شد.
- **خریدار و هاست**: موفقیت دروغین رد/تأیید سفارش پنل وب اصلاح شد؛ دسته قفل‌شده تعریف همگام سوییچ زنده ندارد؛ overflow پورتال IPv6 و نام طولانی اصلاح شد؛ تب مرده و فوکوس قوانین مینی‌اپ هر دو پنل اصلاح شد؛ لندینگ نماینده رکورد تکراری/مستر/نامعتبر را فیلتر می‌کند؛ بازیابی ژورنال آپدیت هاست زیر قفل آپدیت رفت؛ نشت برند پیش‌نمایش نماینده بسته شد.
- **دامنه از منوی rmd واقعاً اعمال می‌شود**: گزینهٔ ۱۱ «دامنه» و `rmd domain` / `rmd ip` دیگر به داخل پنل ارجاع نمی‌دهند؛ تغییر با marker یک‌بارمصرف در دیتابیس و config.json یکدست ثبت، صدور گواهی خودکار شروع و پنل روی حالت تازه بالا می‌آید؛ rollback فقط در شکست واقعی با علت روشن.
- **نصب مجدد نود**: `curl -fsSL https://github.com/RMDxRambod/RMD-Panel/releases/latest/download/install-rmd-node.sh | sudo bash -s -- reinstall` باینری و سرویس نود را از نو و سالم نصب می‌کند ولی هویت، اتصال به همان پنل، کاربران، IPها و مصرف حفظ می‌شود؛ کد اتصال تازه و تأیید دوباره لازم نیست و زمان باقی‌ماندهٔ خریدار تغییر نمی‌کند. کنار سرویس‌های دیگر با preflight پورت امن است و در شکست rollback خودکار دارد.
- دستور نصب نود همان قبلی است و عوض نشده؛ فقط پنل آپدیت شود، نصب دوبارهٔ نود لازم نیست.

v1.0.54: twelfth audit round. Early-failure operation guard release, systemd space escaping for data_dir, heartbeat meta rewrite no longer defeats staged-update expiry or wakes the root helper, single-pass placeholder substitution, JSON-aware data_dir splitting, connection removal cleans tenants/acme, rollback marker ownership, ACME renewal join on stop, global pre-route UDP flood cap, atomic commit-first pre-restore snapshot append, backup size cap before RAM copies, saveState failure keeps live rollback guard, orphan helper claim resume, degraded retrying node config store, NOWPayments/Rialit/Zarinpal strict verification from stored refs, heartbeat cannot resurrect deleted/disabled clients, no PAYG on disabled default node, CGNAT/reserved IP rejection, per-method tx uniqueness, settle-before-mutate, atomic client deletion with PAYG close, broadcast/unregister races, capped fallback HTTPS/ACME listeners, collision-resistant rate limiter, honest order approve/reject, locked synced category switch removed, portal overflow, mini-app rules focus on both panels, reseller landing filtering, host update journal recovery under lock, reseller preview brand leak.  Domain/IP mode from the rmd menu now actually applies (one-shot marker persisted into the DB, unified with config.json, automatic certificate issuance, rollback only on real failure). Node reinstall: `install-rmd-node.sh reinstall` reinstalls binary/service/files while preserving identity, panel connection, users, IPs and usage; no new join code, no re-approval, remaining time unchanged, port preflight and automatic rollback. The node install command is unchanged; update the panel only, no node reinstall.

# RMD PANEL v1.0.53

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.0.53

- **دور یازدهم ممیزی**: تزریق فرمان root از data_dir نود و اجرای .prev با root و checksum جعلی بسته شد (pin ریشه‌مالک)؛ شکست وسط rollback مجموعه قبلی را برمی‌گرداند؛ race چندپنلی نود و alias symlink و قفل publish تننت و GC زیر قفل اصلاح شد؛ نصب نود بدون python3 کار می‌کند؛ marker resolv ریشه‌مالک شد؛ گارد operation سمت shell compare-and-delete گرفت؛ دانلود آپدیت نود روی دیسک پر و دانلود اسکریپت‌ها سقف حجم گرفت؛ systemctl timeout گرفت؛ تست ACME deterministic شد.
- **پول و امنیت**: بدهی PAYG حذف کاربر دیگر پاک نمی‌شود و روی نود غیرفعال هزینه per-user نیست؛ tx CubePay از authority ذخیره‌شده ساخته می‌شود؛ SubDomain نماینده یکتا و دامنه مستر رد می‌شود؛ flood کال‌بک/مینی‌اپ rate-limit و save فقط dirty گرفت؛ anti-replay initData canonical شد؛ broadcast scope تخلیه‌شده حذف می‌شود؛ کلید Public API revokeشده فوری از کار می‌افتد.
- **خریدار و هاست**: آپدیت امن و برگشت بکاپ هاست واقعاً اجرا می‌شود؛ دکمه مرده viewer، زمان‌بندی خالی، بستن تیکت، برند بلند، رسید گمشده و تمدید lifetime اصلاح شد؛ کش heartbeat رمز کهنه ندارد و fingerprint ارزان شد؛ آپدیت هاست پیش‌چک دیسک دارد؛ وبهوک DNS timeout و پاسخ‌های شبکه سقف حجم گرفتند؛ مبلغ کارت‌به‌کارت مینی‌اپ کهنه نمی‌ماند؛ لندینگ دامنه نماینده خنثی شد؛ broadcast موفقیت دروغین نمی‌دهد؛ برچسب‌های خام فارسی شدند.
- دستور نصب نود همان قبلی است و عوض نشده؛ فقط پنل آپدیت شود، نصب دوبارهٔ نود لازم نیست. توجه: rollback نصب‌های خیلی قدیمی بدون pin روت عمداً بسته است؛ یک بار آپدیت با نصب‌کننده pin را می‌سازد.

v1.0.53: eleventh audit round. Node data_dir root command injection and root execution of .prev with forgeable checksum closed (root-owned pin), mid-rollback rescue, multi-panel node races, symlink alias isolation, tenant publish lock, GC off the agent lock, python3-free node install, root-owned resolv marker, shell operation guard compare-and-delete, disk-full node update and script download size caps, systemctl timeouts, deterministic ACME test, PAYG deletion debt and disabled-node billing, CubePay tx authority, unique reseller subdomain, callback/mini-app flood limits with dirty-only saves, canonical initData anti-replay, broadcast scope cleanup, instant API key revocation, host safe-update/rollback execution, viewer dead buttons, ticket close state, heartbeat cache freshness, host update disk preflight, webhook DNS timeout, capped network reads, stale card amount, neutral reseller landing, honest broadcast result. The node install command is unchanged; update the panel only, no node reinstall.

# RMD PANEL v1.0.52

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.0.52

- **دور دهم ممیزی**: دکمه تأیید مودال‌های پنل هاست که از دور ششم مرده بود درست شد؛ restore بکاپ دارای گواهی ACME کار می‌کند؛ احراز نود هاست امضای Ed25519 و instance را الزامی می‌کند و چرخه credential سفت شد؛ race PAYG هاست و بچ PAYG سرور همه‌یا‌هیچ شد؛ سفارش provisioning گیرکرده خودکار بازیابی می‌شود؛ verify درگاه‌ها هم‌سطح و سخت‌گیرانه و tx یکتا شد؛ idempotency مینی‌اپ هر دو پنل رکورد مالی را از تخلیه محافظت و پاسخ حساس را ذخیره نمی‌کند؛ auto-renew سقف مبلغ تأییدشده دارد؛ کد هدیه ایمپورت‌شده نامحدود نمی‌شود.
- **نصب و نود**: race کلید ACME، هوک ssl_issue وابسته به وضعیت لحظه اجرا، گارد آپدیت بدون پنجره، symlink backups در rmd backup، traversal backup_dir helper، اثبات stop rollback، containment با ancestor symlink، data_dir سفارشی و staged update، چرخش لاگ، rmd port هم‌رفتار daemon، join_code_file، update.sh شروع دستی، موفقیت دروغین installer، uninstall کامل، snapshot تننت اتمیک بدون ریست سقف فشار، قفل agent per-connection، retry دانلود نود با backoff و resume و پیش‌چک دیسک، fsync state.
- **خریدار**: تکرار رمز مودال اجباری، وضعیت سفارش فارسی، کد خالی بدون موفقیت دروغین، برچسب تست پنل داینامیک، شمارش سرور از API خریدار حذف، پاسخ خالی تیکت با بازخورد، موجودی کیف پول خاموش پنهان، thread body هاست سقف‌دار، کش heartbeat هاست، تب تم کیبوردپذیر، کپی DNS ناموجود صادقانه، وضعیت عمومی فقط تجمیعی، شیت خرید بدون کیبورد خودکار، برچسب کپی صادقانه، برند بلند و نام کاربری بلند بدون سرریز، نام سرویس قفل از UI حذف.
- دستور نصب نود همان قبلی است و عوض نشده؛ فقط پنل آپدیت شود، نصب دوبارهٔ نود لازم نیست.

v1.0.52: tenth audit round. Host confirm modals fixed, ACME-cert backup restore, signed node auth on host with tightened credential lifecycle, host PAYG race and all-or-nothing server PAYG batch, stuck provisioning recovery, strict gateway verification with unique tx, financial-record-safe mini-app idempotency without sensitive replay, auto-renew price cap, bounded imported gift codes, ACME key race, runtime-state ssl hooks, windowless update guard, rmd backup symlink guard, helper traversal, verified rollback stop, symlinked-ancestor containment, custom data_dir staged updates, log rotation recovery, daemon-consistent rmd port, atomic tenant snapshot without pressure-cap reset, per-connection agent apply, node update backoff/resume/disk preflight, state fsync, buyer UX fixes. The node install command is unchanged; update the panel only, no node reinstall.

# RMD PANEL v1.0.51

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.0.51

- **دور نهم ممیزی — نصب و نود**: نوشتن root از symlink کاشته‌شده در پوشه سرویس بسته شد؛ symlink پوشه backups پنل و نود رد می‌شود؛ مسیرهای data_dir/join_code_file کانفیگ نود داخل نمونه محدود شدند؛ دورزدن سقف حجم restore با symlink گواهی بسته شد؛ stop اثبات‌شده پیش از تغییر کانفیگ/کد نود و health هویتی نود آمد؛ markerهای resolver/firewall در reinstall legacy حفظ می‌شوند؛ preflight دامنه/ایمیل/پورت پیش از wipe؛ وضعیت سرویس update.sh تازه خوانده می‌شود؛ checksum bundle پیش از اجرای باینری اجباری شد؛ فضای دیسک restore روی filesystem مشترک جمع می‌شود؛ rmd port پورت رزرو/اشغال را رد و در شکست rollback می‌کند؛ ssl_issue سرویس خاموش را زنده نمی‌کند؛ کلید حساب ACME زود ذخیره می‌شود؛ race گارد آپدیت بسته شد.
- **پول و امنیت**: کد هدیه پنل وب دیگر نامحدود نیست و legacy نامحدود هم هنگام استفاده محدود می‌شود؛ reconcile ربات تنظیمات تازه را بازنویسی نمی‌کند؛ race انتقال مالکیت گیت‌وی هر دو پنل بسته شد؛ حدس کد کوپن/هدیه rate-limit گرفت؛ پروویژن و تمدید ربات نماینده مالکیت/تعلیق/سقف را بازبینی می‌کند؛ سقف callback درگاه هر دو پنل در برابر موازی‌سازی مقاوم شد؛ idempotency مینی‌اپ سقف و حذف پاسخ حساس گرفت.
- **خریدار**: سوییچ دانلود بازی به‌تنهایی دیگر بازی‌ها را قطع نمی‌کند و خریدار ربات سرور دانلود پیش‌فرض دارد؛ فرم ثبت IP پورتال تم‌دار هاست کار می‌کند؛ کپی کارت نماینده برای کاربر منقضی/پورتال خاموش بن‌بست نیست و دامنه مستر نشت نمی‌کند؛ وضعیت سرور ربات فقط «سرورها: آنلاین/آفلاین» است؛ دکمه تست مصرف‌شده و کپی خالی دروغین حذف شد؛ مینی‌اپ سرور انگلیسی کامل و تب‌هایش کیبوردپذیر شد؛ فوکوس و جست‌وجوی هدر و تب موبایل هاست اصلاح شد.
- **بار**: اعمال snapshot تننت دیگر کوئری DNS را قفل نمی‌کند؛ flush مصرف و چرخش لاگ نود اصلاح شد؛ نمای پنل فروش خطی و بدون لود تکراری زیر قفل شد؛ trackerهای login/portal در برابر flood مقاوم شدند؛ سقف relay پیش از dial رزرو می‌شود؛ outbox وبهوک رکورد جدا گرفت؛ billing PAYG بدون decrypt همه کلاینت‌ها و با یک fsync؛ eviction کش، round-robin broadcast، نشت اتصال dial و attempts هاست اصلاح شدند.
- دستور نصب نود همان قبلی است و عوض نشده؛ فقط پنل آپدیت شود، نصب دوبارهٔ نود لازم نیست.

v1.0.51: ninth audit round. Root symlink-write guards, backups symlink rejection, node config containment, restore materialized-size cap, verified node stop and identity health, legacy marker preservation and preflight, fresh update service state, mandatory bundle checksum before execution, shared-filesystem restore disk accounting, rmd port guard with rollback, ssl_issue service-state respect, early ACME account-key persistence, update-guard race, bounded gift codes, reconcile merge, gateway ownership races on both panels, code-guessing rate limits, reseller provision/renew rechecks, parallel-proof gateway callback caps, capped mini-app idempotency without sensitive replay, game-download switch inheritance, themed portal IP form, reseller delivery copy for expired clients, aggregate buyer server status, full English mini-app, lock-free tenant snapshot apply, linear sales panel view, flood-proof login trackers, pre-dial relay caps, separate webhook outbox, lean PAYG billing. The node install command is unchanged; update the panel only, no node reinstall.

# RMD PANEL v1.0.50

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.0.50

- **دور هشتم ممیزی — نصب و آپدیت**: باندل آفلاین با اسکریپت‌های canonical همگام و در CI/release با cmp قفل شد؛ بکاپ uninstall قابل restore شد (WAL/SHM/version و sidecarها)؛ دانگرید staged قدیمی نود بسته شد؛ migrate پیش از حذف v1 معماری/ELF/نسخه/checksum اجباری را ثابت می‌کند؛ uninstall پیش از stop آرشیو امن می‌سازد؛ restore sidecarها را ژورنال‌دار swap و در شکست سرویس را برمی‌گرداند؛ rollback دیگر .prev را مصرف نمی‌کند؛ CLI ‏rmd از همان تگ ریلیز نصب‌شده می‌آید نه latest؛ فضای دیسک پیش از stop چک می‌شود؛ tenant حذف‌شده GC با مهلت ۳۰ روز و سقف حجم گرفت.
- **پول و امنیت**: سفارش درگاه بدون رزرو هم منقضی و پرداخت دیرهنگام به کیف پول برمی‌گردد؛ درگاه غیرفعال‌شده پرداخت معتبر قبلی را گم نمی‌کند؛ /status دامنه مشترک نماینده خنثی و بدون سرور مستر شد؛ بادی بزرگ پیش احراز خوانده نمی‌شود؛ سرریز سقف ترافیک نماینده، برخورد PAYG دو نماینده، مسموم‌سازی stamp/IP نود، ارتقای scope wallet، fingerprint شارژ گروهی و credential در URL وبهوک بسته شدند؛ دانلود بازی با سوییچ کاربر واقعاً باز می‌شود.
- **بار و خرابی**: heartbeat هر دو پنل config_hash و خواندن نقطه‌ای گرفت و کانفیگ کامل تکراری برنمی‌گردد؛ قفل SQLite/SQL حین ارسال تلگرام نگه داشته نمی‌شود و ارسال ربات سرور بعد از unlock flush می‌شود؛ snapshot پیش-restore هر دو پنل سقف تعداد/حجم و گزارش دیسک گرفت؛ بکاپ هاست جریانی و کم‌حافظه شد؛ DNS miss coalesce و کش منفی کوتاه گرفت؛ کار پس‌زمینه per-tenant و آپ‌استریم بودجه سراسری گرفتند.
- **خریدار و نماینده**: تمدید اشتراک مادام‌العمر دیگر آن را محدود نمی‌کند؛ وضعیت مینی‌اپ هر دو پنل مؤثر شد (فعال/منقضی/حجم تمام/غیرفعال) و «سرورها: آنلاین» با degraded یا نود غیرفعال دروغ نمی‌گوید؛ نشت دامنه مستر در کارت تحویل نماینده بسته شد؛ فوکوس کپی fallback و تغییر زبان و مینی‌اپ حفظ می‌شود؛ عنوان پورتال انگلیسی و ناوبری موبایل باریک اصلاح شد.
- دستور نصب نود همان قبلی است و عوض نشده؛ فقط پنل آپدیت شود، نصب دوبارهٔ نود لازم نیست.

v1.0.50: eighth audit round. Offline bundle synced and cmp-locked in CI/release, restorable uninstall backups, node staged-downgrade guard, migrate preflight (arch/ELF/version/mandatory checksum), safe uninstall ordering, journaled restore sidecars, non-consuming rollback, release-pinned rmd CLI, disk-space preflight before stop, deleted-tenant GC, gateway order expiry with late-payment wallet refund, disabled-gateway settlement, neutral reseller /status, pre-auth body limits, reseller cap overflow, PAYG cross-reseller collision, node stamp/IP poisoning, wallet scope escalation, bulk-charge fingerprint, webhook URL credentials, working per-client game-download switch, config_hash heartbeats, bot sends outside locks, capped pre-restore snapshots, streaming host backup, DNS miss coalescing, lifetime renew, effective mini-app status and honest server online state, reseller delivery brand leak, focus fixes. The node install command is unchanged; update the panel only, no node reinstall.

# RMD PANEL v1.0.49

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.0.49

- **دور هفتم ممیزی**: health پنل هویتی شد (unit فعال + endpoint نسخه + مالک listener + سه پروب پیاپی) و پاسخ پروسهٔ دیگر یا 500 سالم حساب نمی‌شود؛ وضعیت cross-process آپدیت و قفل مشترک installer/helper/CLI/restore/نود؛ همگام‌سازی state آپدیت دستی و rollback کامل helper با پورت DB؛ آپدیت هاست با اثبات سلامت بعد restart و بازیابی journal در بوت و blacklist فقط خطای قطعی؛ snapshot پیش-restore در هر دو پنل قابل دانلود/بازیابی/تأیید شد.
- **پول و امنیت**: قیمت نمایشی و شارژ یکی شد (کمپین/خرید اول در آنلاین/کیف‌پول/مینی‌اپ)؛ سفارش awaiting_payment منقضی و کوپن/سهم کیف‌پول آزاد می‌شود؛ رزرو اتمیک خرید اول؛ retry join نود به کلید هویت ثبت‌شده گره خورد؛ race سقف نماینده بسته شد؛ کلید read کد تخفیف و متن تیکت را نمی‌بیند؛ CubePay شناسهٔ قطعی گرفت.
- **بار و خرابی**: semaphore آپ‌استریم دیگر اسلات نمی‌دزدد؛ sendPhoto و بکاپ بات timeout و بیرون قفل؛ رمزنگاری بکاپ هاست سریع و بدون قفل نوشتن طولانی؛ ACME نود و سرور single-flight/backoff و جفت cert اتمیک؛ بادی بزرگ پیش احراز خوانده نمی‌شود؛ broadcast و اعلان هاست بودجهٔ زمانی گرفتند.
- **خریدار**: نشت برند صفحهٔ خطای پورتال بسته شد؛ چیپ NONE و «همه بازی‌ها»ی دروغین اصلاح شد؛ فوکوس کیبورد مینی‌اپ حفظ می‌شود؛ تمدید با فروش خاموش بن‌بست نیست؛ پورتال بعد انقضا در تب باز منقضی نشان می‌دهد؛ پلن بالای ۲۰ ربات صفحه‌بندی دارد؛ خطای شبکه وضعیت دروغین نمی‌سازد؛ لینک اشتراک نامعتبر صفحهٔ راهنمای فارسی دارد.
- دستور نصب نود همان قبلی است و عوض نشده؛ فقط پنل آپدیت شود، نصب دوبارهٔ نود لازم نیست.

v1.0.49: seventh audit round. Identity-checked panel health, cross-process update guard and shared install locks, host update health proof with boot journal recovery, usable pre-restore snapshots on both panels, quote equals charge including campaign/first-buy, awaiting-payment expiry, first-buy reservation, node join retry bound to the registered identity key, reseller cap races, read-key redaction, upstream semaphore fix, Telegram timeouts outside the bot lock, fast host backup encryption, ACME single-flight/backoff and atomic cert pairs, portal brand leak and false game chips fixed. The node install command is unchanged; update the panel only, no node reinstall.

# RMD PANEL v1.0.48

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.0.48

- **اصلاح rollback اشتباه آپدیت پنل سرور**: باینری پیش از bind پورت، صدور گواهی را هم‌زمان انجام می‌دهد (IP تا ۹۰ ثانیه، دامنه تا ۵ دقیقه) و health قدیمی نصب‌کننده فقط حدود ۲۰ ثانیه صبر می‌کرد؛ روی سرور کم‌منبع آپدیت سالم rollback می‌شد. health حالا تا ۳۹۰ ثانیه با پروب پورت واقعی DB و هر دو loopback و scheme صبر می‌کند و روی unit مرده سریع شکست می‌خورد.
- **دور ششم ممیزی**: نصب تازهٔ ناتمام بن‌بست نمی‌شود، آپدیت/rollback داخل پنل روی نصب غیرروت با helper روت محدود کار می‌کند، staged نود بعد قطع برق اعمال می‌شود و منطقش به Go یکی شد، بکاپ نود snapshot کامل با marker است و بکاپ ناقص روی کانفیگ سالم برنمی‌گردد، flock و تایم‌اوت دانلود نصب‌کننده‌ها، تعویض دامنه/IP صادقانه پروب می‌شود.
- **هاست**: بیلینگ heartbeat واقعاً commit می‌شود، SSRF درگاه‌های Aban/Residesh بسته شد، بکاپ مرکزی بزرگ قابل restore و پیش ارسال verify می‌شود، آپدیت هاست اتمیک و journalدار شد، race migration، فرم IP، زبان دامنه نماینده، TOTP اتمیک و lockout reauth، ماسک کد تخفیف برای viewer/operator، بیلینگ sweep-line و دفتر روزانه، وبهوک deadline کلی، broadcast نرخ‌محدود.
- **سرور و نود**: rate limiter API دیگر O(N²) نیست، RegisterIP تراکنشی شد، ثبت IP cross-tenant رد می‌شود، heartbeat سبک بدون snapshot تکراری، broadcast صف و worker جدا، بودجه سراسری tenantها، سقف اتصال HTTP و صف KDF محدود، TOTP مدیر اضافه پایدار، سقف بکاپ یکدست و snapshot پیش restore، لاگ مسیر داغ نمونه‌برداری، وضعیت سرورها در ربات و مینی‌اپ فقط آنلاین/آفلاین.
- **خریدار و دسترسی‌پذیری**: pillهای پورتال واقعی شدند، مینی‌اپ سرور بن‌بست پرداخت و تمدید خاموش ندارد و انگلیسی کامل شد، نشت برند صفحه API ثبت IP بسته شد، نئون و تم پورتال واقعی و خانواده‌های تم CSS متمایز دارند، کنتراست دکمه اصلی، کیبورد/فوکوس/ARIA فرانت و مینی‌اپ و پنل هاست.
- دستور نصب نود همان قبلی است و عوض نشده؛ فقط پنل آپدیت شود، نصب دوبارهٔ نود لازم نیست.

v1.0.48: sixth audit round. Fixes false update rollback on low-resource servers (certificate issuance blocks the panel listener while the old health check waited only ~20s; now up to 390s probing the real DB port), fresh-install dead ends, non-root in-panel update helper, node staged update after power loss, complete node backup snapshots, host heartbeat billing commit, gateway SSRF, large central backup restore, atomic host update, transactional RegisterIP, lightweight heartbeat, broadcast worker, global tenant budgets, HTTP/KDF limits, persistent TOTP spend, honest portal status pills, mini-app payment/renew dead ends and full English, brand leaks, real theme families, contrast and keyboard/focus/ARIA. The node install command is unchanged; update the panel only, no node reinstall.

# RMD PANEL v1.0.47

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.0.47

- **دور پنجم ممیزی و یکپارچه‌سازی هر دو پنل (هاست و سرور)**: قرارداد API دو پنل یکی شد؛ مثال ساخت کاربر با `username`/`days`/`client_limit` در هر دو پنل کار می‌کند و پاسخ ساخت و خواندن کاربر `subscription_url` و `dns_primary` و `dns_secondary` و `ip_password` دارد (در قالب استاندارد زیر `data`). کلید فقط‌خواندنی لینک و رمز IP را نمی‌بیند، scopeهای `cache:write` و `policies:write` اضافه شدند، scope نوشتن خواندن همان بخش را هم می‌دهد، تیکت با `read` خوانده می‌شود و پاسخ کلید API و OpenAPI هاست با پنل سرور هم‌قرارداد شد (`key` رکورد، `api_key` خامِ یک‌بارنمایش، `rate_per_min`).
- فرانت فارسی کامل شد: وضعیت‌ها و عددها و تاریخ‌های BotWebPanel و SalesBotSection فارسی و جلالی/تهران شدند، کارت تلگرام تاریخ جلالی و متن جایگزین فارسی دارد، غلط‌های پرتال و متن انگلیسیِ مانده در UI فارسی درست شد، راهنمای انگلیسی کامل (`guide-en.html`) و راهنمای API انگلیسی آمد، تقویم `datetime-local` با تم پنل (`color-scheme`) و معادل شمسی نشان داده می‌شود، لیست کاربران موبایل صفحه‌بندی شد و «نامحدود» پرتال فارسی و واحدش درست شد.
- بکاپ و بازیابی سفت‌تر شد: جدول‌های زنده و آینده و کلیدهای ناشناختهٔ کانفیگ در رفت‌وبرگشت حفظ می‌شوند، بکاپ ساده secretها را بازنویسی نمی‌کند، بازیابی نوع و ارجاع و یکتایی را اعتبارسنجی می‌کند و نشست‌ها بعد از بازیابی باطل می‌شوند؛ در سرور هم بکاپ ناقص قدیمی بخش‌های غایب را نگه می‌دارد و تنظیم خراب بازنویسی نمی‌شود.
- ربات و مینی‌اپ و درگاه: صف رسید خودکار و برودکست با پیام سمی گیر نمی‌کند و دوباره تلاش می‌شود، صفحه‌های انگلیسی خریدار فارسیِ مانده ندارند، حجم کسری گیگ و مدت ماه+روز درست حساب می‌شود، گزارش روزانه یک بار در روز تهران می‌آید و دفتر PAYG دقیق و یک‌بارمصرف است.
- نود و مانیتورینگ: کانفیگ اعمال‌شده اعتبارسنجی می‌شود، یکتایی اتمیک شد، وضعیت آنلاین/سالم و نود هرگزمتصل‌نشده درست دیده می‌شود، خطای یک قدم دوره‌ای بقیه را نمی‌خواباند و تحویل وبهوک تک‌پروازی شد.
- `rmd.sh`: خطای systemctl دیگر بلعیده نمی‌شود و با پیام فارسی و کد خروج نشان داده می‌شود؛ منو با EOF تمیز خارج می‌شود.
- دستور نصب نود همان قبلی است و عوض نشده؛ فقط پنل آپدیت شود، نصب دوبارهٔ نود لازم نیست.

v1.0.47: fifth audit/integration round across both panels (host and server). The API contract is now identical on both: the create-user example (`username`/`days`/`client_limit`) works on either panel and create/read answers carry `subscription_url`, `dns_primary`, `dns_secondary` and `ip_password` (under `data` with the standard envelope). Read-only keys never see the link or IP password, `cache:write`/`policies:write` scopes were added, a write scope also reads its own resource, tickets read with `read`, and host API-key responses plus OpenAPI now match the server panel (`key` = record, `api_key` = raw shown once, `rate_per_min`). Persian frontend completed: BotWebPanel/SalesBotSection statuses, numbers and Jalali/Tehran dates, Telegram card Jalali date with Persian fallbacks, portal typos and leftover English in the Persian UI fixed, full English guide (`guide-en.html`) and English API guide, `datetime-local` follows the panel theme (`color-scheme`) with a Jalali equivalent, mobile clients paginated, portal Unlimited localized and unit-scaled. Backup/restore hardened: live/future tables and unknown config keys survive round-trips, plain backups cannot overwrite secrets, restore validates types/references/uniqueness and invalidates sessions; server partial backups keep absent sections and corrupt settings are never overwritten. Bot/mini-app/gateways: poison messages no longer starve the auto-receipt/broadcast queues, English buyer screens carry no leftover Persian, fractional GB and month+day durations compute correctly, daily report once per Tehran day, exact idempotent PAYG ledger. Node/monitoring: applied-config validation, atomic uniqueness, honest online/healthy and never-connected states, isolated periodic-step failures, single-flight webhook delivery. `rmd.sh` surfaces systemctl errors with a Persian message and exit code, and its menu exits cleanly on EOF. The node install command is unchanged; update the panel only, no node reinstall.

# RMD PANEL v1.0.46

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.0.46

- **دور چهارم ممیزی هر دو پنل (هاست و سرور)**: پول یک‌بارمصرف سفت‌تر شد؛ دابل‌تپ انتقال و خرید کیف‌پول فقط یک بار اثر می‌گذارد، شارژ گروهی دستهٔ یکتا و کلید یک‌بارمصرفی پایدار دارد، تمدید خودکار claim اتمیک گرفت و چک‌پوینت مینی‌اپ با خود سفارش ثبت می‌شود تا replay و دابل‌سابمیت شارژ دوبل نسازد؛ قیمت و تخفیف مینی‌اپ در سرور دوباره حساب می‌شود.
- بکاپ و آپدیت هاست: بکاپ رفت‌وبرگشت و فایل خراب درست تشخیص داده می‌شود، مسیرهای محافظت‌شده کپی/حذف نمی‌شوند، قفل آپدیت جلوی اعمال و رول‌بک هم‌زمان را می‌گیرد، بکاپ ناقص پاک و هرگز انتخاب نمی‌شود، زیپ با نسخهٔ ناهمخوان بلک‌لیست می‌شود، مهاجرت اول روی کپی دیتابیس اجرا می‌شود و رول‌بک اسنپ‌شات وضعیت فعلی را نگه می‌دارد و قابل برگشت است؛ خطای رول‌بک دیگر بلعیده نمی‌شود. در سرور هم بکاپ بدون تنظیم و با ارجاع‌ها سالم برمی‌گردد.
- نود و آپدیت: بایندینگ آپدیت نود و مهلت ۷۲ ساعتهٔ آفلاین در رابط کاربری دیده می‌شود؛ آپدیت ناموفق دوباره stage نمی‌شود.
- ربات و مینی‌اپ و درگاه: پیام کارت‌به‌کارت بعد از بن‌بست اول درست می‌آید، دکمهٔ پنل در ربات به کارت PAYG می‌رسد، تحویل مینی‌اپ در موبایل درست است، خطای فروش تب و زیرتب را نگه می‌دارد، پنل موجود هنگام توقف فروش دیده می‌شود، IP ثبت‌شده حذف و جایگزینی درست دارد و برچسب‌ها و خطاها فارسی‌اند.
- فرانت: خطای ۴۰۱ پس‌زمینه وسط فرم ریدایرکت نمی‌کند و نگهبان انقضای نشست آمد، چرخش UUID و ریست ترافیک تأیید می‌خواهد، پیام آپدیت فارسی ساده است، خطاهای API فارسی و خوانا شدند، بکاپ/بازیابی/مسیر مخفی/ادمین‌ها/کلیدها از تأیید رمز دوباره رد می‌شوند و هدف‌های لمسی موبایل و ردیف‌های فشرده درست شدند.
- نصب‌کننده‌ها: asset واقعی ریلیز (`rmd-panel-linux-amd64`/`arm64`، `SHA256SUMS.txt` و `version.json` ریشه) در نصب آنلاین، آپدیت و تست‌ها یکدست شد؛ بستهٔ آفلاین پیش از هر تغییری ELF و نسخه و چک‌سام باینری را با `version.json` تطبیق می‌دهد و کپی‌های `offline-bundle` با اسکریپت‌های تازه بایت‌به‌بایت همگام شدند؛ نصب نود رول‌بک تراکنشی گرفت و کانفیگ ناشناخته یا خراب نود پیش از هر تغییری رد می‌شود.
- دستور نصب نود همان قبلی است و عوض نشده؛ فقط پنل آپدیت شود، نصب دوبارهٔ نود لازم نیست.

v1.0.46: fourth audit round across both panels (host and server). Money paths are tighter: transfer and wallet-buy double-taps apply once, bulk charge uses a unique batch with a stable idempotency key, auto-renew takes an atomic claim, and the mini-app checkpoint commits with the order so replays and double-submits cannot double-charge; mini-app price/discount is recomputed server-side. Host backup/update: round-trip and corrupt backups are handled, protected paths are never copied or deleted, the update lock blocks concurrent apply/rollback, incomplete backups are deleted and never selected, version-mismatched zips are blacklisted, migrations run on a DB copy first, and rollback snapshots current state, stays undoable, and never swallows errors; server backup restore handles absent settings and references. Node update binding and the 72h offline grace are visible in the UI. Bot/mini-app/gateways: card-payment messaging after the first dead end, PAYG panel button, mobile mini-app delivery, sales errors keep tab/sub-tab, existing panels stay visible while sales are paused, registered-IP delete/replace, Persian labels and errors. Frontend: background 401 no longer redirects mid-form (session-expired guard), UUID rotation and traffic reset ask first, plain Persian update message, friendly Persian API errors, reauth for backup/restore/secret-path/admins/keys, mobile touch targets. Installers: real release assets (`rmd-panel-linux-*`, `SHA256SUMS.txt`, root `version.json`) unified across online install, update and tests; the offline bundle verifies ELF, version and checksum against `version.json` before touching anything and its copies are byte-identical to the fresh scripts; node install gained transactional rollback and refuses unknown/corrupt node config up front. The node install command is unchanged; update the panel only, no node reinstall.

# RMD PANEL v1.0.45

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.0.45

- **دور سوم ممیزی هر دو پنل (هاست و سرور)**: پول و یک‌بارمصرفی سفت شد؛ رسید کارت‌به‌کارت تکراری بین سفارش‌ها رد می‌شود، رزرو خرید اول اتمیک است، آپدیت تکراری تلگرام و دابل‌سابمیت مینی‌اپ/کیف‌پول فقط یک بار اثر می‌گذارد، کمیسیون و کش‌بک دوبل نمی‌شود و ادمین اضافه و اپراتور دست به پول نمی‌زنند.
- امنیت و دسترسی: دورزدن TOTP ادمین فرعی بسته شد، نقش viewer توکن و رمز ثبت‌نام و مسیر دیتابیس نمی‌بیند، کلید API در پاسخ ماسک و scope خواندنی محدود می‌شود، ساخت/چرخش کلید ادمین reauth می‌خواهد، وبهوک‌ها گارد گرفتند و CSS تم ضد تزریق پاک‌سازی می‌شود.
- بکاپ و بازیابی: بکاپ بدون نماینده و با نود رفت‌وبرگشت سالم دارد؛ secret وبهوک و LDAP در بکاپ/بازیابی درست می‌آیند و بازیابی ساده خراب نمی‌شود؛ حذف تم ارجاع‌ها را تمیز می‌کند و سقف واردکردن تم هست.
- نود و آپدیت: آپدیت ناموفق نود دوباره stage نمی‌شود و لوپ نصب/رول‌بک نمی‌سازد، آپدیت خودکار بعد از رول‌بک بلاک می‌شود، رد و چرخش کد اتصال نود یک‌بارمصرف و درست است، Flush کش به نود خارجی می‌رسد و ریست ترافیک کاربر نود را تازه می‌کند.
- ربات و مینی‌اپ و درگاه: تیکت سقف و ضدتکرار گرفت، تمدید خودکار گارد دارد و تمدید غیرفعال انجام نمی‌شود، نشت برند مستر به خریدار نماینده بسته شد، کال‌بک درگاه غیرفعال یا تأیید جعلی رد می‌شود و ارسال دوبارهٔ رسید فقط کارت‌به‌کارت است.
- فرانت: خطای لود فرم‌ها را قفل می‌کند، مودال رمز ضعیف خروج و 2FA دارد، بنر آپدیت فقط ادمین می‌بیند، ذخیره‌ها ضد دابل‌کلیک و موفقیت دروغین‌اند و جدول‌ها در موبایل سرریز نمی‌شوند.
- دستور نصب نود همان قبلی است و عوض نشده؛ فقط پنل آپدیت شود، نصب دوبارهٔ نود لازم نیست.

v1.0.45: third audit round across both panels (host and server). Money paths are idempotent end to end: duplicate card receipts across orders are rejected, first-buy reservation is atomic, Telegram update retries and mini-app/wallet double-submits apply once, commission/cashback cannot double-pay, and extra admins/operators cannot touch money. Security: sub-admin TOTP bypass closed, viewer role no longer sees tokens, registration passwords or DB paths, API keys are masked with read-scope redaction, admin-key create/rotate require reauth, webhooks are guarded, and theme CSS is sanitized. Backup/restore round-trips nodes without resellers and carries webhook secrets and LDAP correctly. Node updates: a failed issuance is never re-staged (no install/rollback loop), auto-update is blocked after rollback, gateway join rotate/reject are one-shot, cache flush reaches external gateways, and traffic reset bumps nodes. Bot/mini-app/gateways: ticket caps and dedupe, auto-renew guards, no master-brand leak to reseller buyers, disabled-gateway and bogus-approval callbacks rejected. Frontend load-error, weak-password, admin-only update banner, double-click and mobile-overflow fixes throughout. The node install command is unchanged; update the panel only, no node reinstall.

# RMD PANEL v1.0.44

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.0.44

- **دور دوم ممیزی کامل پنل سرور**: خرید رایگان با روش پرداخت جعلی بسته شد؛ خطای ذخیرهٔ وضعیت ربات دیگر کل داده‌ها را بازنویسی نمی‌کند؛ کیف‌پول نماینده و PAYG قفل و دفتر یک‌بارمصرف گرفت تا شارژ دوبل و گم‌شدن موجودی پیش نیاید؛ سواپ ربات نماینده در هر خطا و حتی panic برمی‌گردد.
- تغییرات کاربر و سیاست از API عمومی و تمدید ربات نماینده حالا نود خارجی را تازه می‌کند؛ حذف و جابه‌جایی کاربر هر دو نود را به‌روز می‌کند؛ توکن DoH حذف‌شده همان لحظه بی‌اعتبار می‌شود؛ ورودی نامعتبر نود رد می‌شود و خطای تازه‌سازی نود موفقیت دروغین نمی‌دهد.
- وبهوک ربات نماینده بدون کلید مخفی رد می‌شود و ربات خاموش آپدیت نمی‌گیرد؛ پلن‌های ربات نماینده بر اساس پروفایل می‌آیند و تغییر قیمت مستر می‌رسد؛ لینک اشتراک نماینده از دامنهٔ خودش ساخته می‌شود و برند مستر به خریدار نماینده نشت نمی‌کند؛ امضای NOWPayments و Plisio درست شد، مبلغ Plisio چک می‌شود و Residesh آدرس کال‌بک را می‌گیرد.
- فرانت: ذخیرهٔ PAYG قیمت نمایشی را صفر نمی‌کند، توکن DoH با لود ناموفق پاک نمی‌شود، نتیجهٔ تست کانال و گزارش و درگاه واقعی دیده می‌شود، ویرایش ذخیره‌نشدهٔ فروشگاه با اکشن دیگر پاک نمی‌شود، IPهای اضافهٔ کاربر هنگام ویرایش حذف نمی‌شوند، پیش‌نمایش لوگو کار می‌کند، حذف‌ها تأیید می‌خواهند، خطای لود صفحه‌ها دیده می‌شود و جدول‌ها در موبایل سرریز نمی‌شوند.
- دستور نصب نود همان قبلی است و عوض نشده؛ فقط پنل آپدیت شود، نصب دوبارهٔ نود لازم نیست.

v1.0.44: second full server-panel audit. Forged free checkout is rejected; bot state load/save failures no longer overwrite data; reseller wallet and PAYG are locked with idempotent ledger entries; reseller bot scope swap always restores. Public API client/policy changes and reseller-bot renewals now bump external nodes; deleted DoH tokens stop working immediately; invalid node input is rejected. Reseller bot webhooks require their secret, reseller plans follow the profile and master price changes, subscription links use the reseller domain without master brand leak, and NOWPayments/Plisio signatures and Residesh callback are fixed. Frontend data-loss, fake-success, load-error, confirmation and mobile-overflow fixes throughout. The node install command is unchanged; update the panel only, no node reinstall.

# RMD PANEL v1.0.43

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.0.43

- **مصرف کاربر دیگر 0 B نمی‌ماند**: ثبت IP در پورتال اشتراک حالا نود خارجی را در heartbeat بعدی تازه می‌کند تا IP ثبت‌شده به نود برسد؛ قبلاً نود لیست IP قدیمی (اغلب خالی) را نگه می‌داشت، کاربر را رد می‌کرد یا ترافیک مستقیم می‌رفت و مصرف در پنل صفر دیده می‌شد.
- اعمال کانفیگ تازه روی نود دیگر مصرف انباشتهٔ محلی کاربر را به مقدار قدیمی پنل برنمی‌گرداند؛ بایت‌های رله‌شده از آخرین heartbeat گم نمی‌شوند و ریست دستی حجم همچنان صفر می‌کند.
- دستور نصب نود همان قبلی است و عوض نشده؛ فقط پنل و نود آپدیت شوند، نصب دوباره لازم نیست.

v1.0.43: per-client usage no longer stays at 0 B. Portal IP registration now bumps the owning gateway so the external node learns the registered IP on its next heartbeat (previously the node kept the stale/empty allowed-IP list and refused or bypassed the subscriber). Applying a fresh config on the node no longer rewinds local cumulative client usage to the panel's stale snapshot, so bytes relayed since the last heartbeat are not discarded; manual traffic reset still zeroes. The node install command is unchanged; update panel and node, no reinstall needed.

# RMD PANEL v1.0.42

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.0.42

- **ممیزی کامل پنل سرور**: دکمهٔ ریست runtime واقعاً کار می‌کند؛ تغییرات کاربر مدیر و سیاست‌ها و قوانین، نود خارجی را تازه می‌کنند؛ بازیابی بکاپ تم‌های اشتراک و کلیدها و وبهوک‌های API را هم برمی‌گرداند و بعد از بازیابی وضعیت زنده و نودها تازه می‌شوند.
- در پنل سرور دکمه‌های آپدیت نود، لغو کد اتصال و لغو کلید اتصال آمد؛ ویرایش نماینده رنگ نئون، انقضا و سقف ترافیک را دیگر بی‌صدا صفر نمی‌کند و قفل تم هنگام ساخت نماینده اعمال می‌شود.
- خطای ذخیره در اکشن‌های نود، حذف‌ها، تم، کلید API و وبهوک دیگر موفقیت دروغین نمی‌دهد؛ ذخیرهٔ فروشگاه ربات و بازیابی بکاپ ربات با عکس از سقف بدنه رد نمی‌شود؛ حذف تم فعال CSS پورتال را پاک می‌کند؛ ساخت نود/نماینده/کاربر نماینده رکورد یتیم نمی‌سازد و زیرمسیر نامعتبر API رد می‌شود و حذف اشتباه انجام نمی‌دهد.
- فرانت: پالیسی کاربر ذخیره می‌شود، فرم کاربر هر ۱۵ ثانیه ریست نمی‌شود، آیدی پشتیبانی ذخیره می‌شود، بازیابی بکاپ تأیید می‌خواهد، رمز نماینده در مودال نمی‌ماند و جدول‌ها در موبایل سرریز نمی‌شوند.
- دستور نصب نود همان قبلی است و عوض نشده.

v1.0.42: full server-panel audit fixes — working runtime reset, gateway config bumps on admin client/policy/rule changes, complete backup restore (themes + API keys/webhooks), node update/revoke UI, reseller edit no longer silently zeroes fields, theme lock on creation, save errors no longer fake success, sales-bot shop/backup body limits, active-theme deletion clears portal CSS, no orphan records, invalid API subpaths rejected, and frontend form/table fixes. The node install command is unchanged.

# RMD PANEL v1.0.41

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.0.41

- **دکمهٔ تأیید نود در انتظار واضح شد**: در پنل سرور دکمهٔ «تأیید» فقط در ستون «عملیات» جدول پهن نودها بود و در موبایل بیرون صفحه می‌افتاد و ردیف باز نود هم تأیید نداشت. حالا بالای جدول، برای هر نود در انتظار یک هشدار با دکمهٔ بزرگ «✅ تأیید این نود»، «رد» و «🗑 حذف نود» هست و بالای ردیف باز همان نود هم همین دکمه‌ها دیده می‌شود و حذف نود برای نود آنلاین/آفلاین هم بالای ردیف باز هست؛ جدول هم افقی اسکرول می‌شود. در پنل هاست دکمهٔ تأیید و حذف کارت نود بزرگ و واضح شد و حذف دیگر فقط در منوی سه‌نقطه نیست.
- دستور نصب نود همان قبلی است و عوض نشده.

v1.0.41: pending-node approval is now unmissable. On the server panel the Approve button lived only in the wide gateways table's Actions column, off-screen on mobile, and the expanded row had no approve action; now a warning banner above the table and the top of the expanded row both carry a large "✅ Approve this node", Reject and "🗑 Delete node", delete is also at the top of every expanded row, and the table scrolls horizontally. The host panel's approve and delete buttons are large and clear too, no longer hidden in the dots menu. The node install command is unchanged.

# RMD PANEL v1.0.40

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.0.40

- **ممیزی و سخت‌سازی گواهی IP**: اگر پورت پنل خودش ۸۰ باشد و نود پیش‌فرض غیرفعال، تمدید گواهی IP دیگر گیر نمی‌کند؛ خود پنل چالش HTTP-01 را روی همان پورت جواب می‌دهد.
- شکست تمدید وقتی گواهی فعلی هنوز معتبر است دیگر پشت وضعیت «معتبر» پنهان نمی‌شود: وضعیت «ناموفق» با علت فارسی، زمان تلاش بعدی و فعال‌ماندن HTTPS با گواهی فعلی در تنظیمات ← گواهی‌ها و `rmd status` دیده می‌شود و فاصلهٔ تلاش‌ها پلکانی است.
- لینک وبهوک و مینی‌اپ روی IPv6 با براکت درست ساخته می‌شود.
- سوییچ زندهٔ HTTP به HTTPS اگر در بستن دوبارهٔ پورت گیر کند، پنل را خواب نمی‌گذارد: تلاش دوباره و در بدترین حالت برگشت به HTTP تا ری‌استارت بعدی.
- دستور نصب نود همان قبلی است و عوض نشده.

v1.0.40: IP-certificate audit hardening. Renewal works when the panel itself owns port 80 with the default node disabled (the panel answers the HTTP-01 challenge on its own listener); a failed renewal while the current certificate is still valid is no longer masked as plain "valid" — status shows the failure, Persian cause, next retry and HTTPS still on, with backoff; IPv6 webhook/miniapp origins are bracketed correctly; the live HTTP->HTTPS swap retries the rebind and falls back to plain HTTP instead of leaving the panel down. The node install command is unchanged.

# RMD PANEL v1.0.39

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.0.39

- **گواهی HTTPS برای IP سرور (حالت بدون دامنه)**: وقتی پنل سرور با `--ip` یا دامنهٔ خالی بالا می‌آید، خودش خودکار برای IP عمومی سرور از Let's Encrypt با پروفایل `shortlived` گواهی می‌گیرد و روی `https://<IP-سرور>:<پورت-پنل>` بدون هشدار مرورگر بالا می‌آید. این گواهی‌ها حدود ۱۶۰ ساعت (نزدیک ۶ روز) اعتبار دارند و پنل قبل از انقضا (از نیمهٔ عمر) خودکار تمدیدشان می‌کند و بدون ری‌استارت دستی تعویض می‌شوند. اعتبارسنجی با HTTP-01 روی پورت ۸۰ است؛ پورت ۸۰ باید از اینترنت باز باشد.
- **شکست صدور پنل را نمی‌خواباند**: اگر پورت ۸۰ بسته باشد، IP خصوصی/NAT باشد یا Let's Encrypt موقتاً محدود کند، پنل با HTTP بالا می‌ماند، علت و راه‌حل فارسی در تنظیمات ← گواهی‌ها و `rmd status` دیده می‌شود و تلاش با فاصلهٔ پلکانی ادامه پیدا می‌کند؛ به‌محض موفقیت، پنل زنده به HTTPS سوییچ می‌کند. نصب‌های IP موجود هم با آپدیت خودکار گواهی می‌گیرند.
- **تعامل با نود پیش‌فرض**: وقتی نود پیش‌فرض فعال است چالش صدور از همان پورت ۸۰ رله پاسخ داده می‌شود؛ وقتی غیرفعال است پنل موقتاً فقط برای چالش روی پورت ۸۰ گوش می‌دهد تا تمدید در حالت «فقط پنل» هم کار کند. اگر نود جدا روی همین سرور پورت ۸۰ را گرفته باشد صدور ناموفق می‌شود و علتش فارسی گفته می‌شود.
- **تلگرام روی IP، صادقانه**: وبهوک ربات روی `https://IP` فقط وقتی وصل می‌شود که پورت پنل یکی از 443/80/88/8443 باشد (محدودیت خود تلگرام)؛ مینی‌اپ و پرداخت آنلاین با گواهی IP فعال می‌شوند ولی تلگرام ممکن است مینی‌اپ روی IP را رد کند و دامنهٔ واقعی مطمئن‌تر است. این محدودیت در پنل و نصب‌کننده صریح نوشته شده.
- نصب‌کننده در پایان نصب IP آدرس HTTPS و وضعیت گواهی را چاپ می‌کند و `--show-info` هم همین را نشان می‌دهد.
- **اصلاح اتصال نود با آدرس کپی‌شده از مرورگر**: اگر آدرس پنل مشتری با مسیر مخفی ادمین و `/ui` (مثل `https://domain:88/<مسیر-مخفی>/ui`) به نصاب نود داده شود، مسیر اضافه خودکار حذف و فقط origin (`https://domain:88`) ذخیره می‌شود؛ قبلاً join به مسیر اشتباه می‌رفت، 404 می‌گرفت و نود در وضعیت error می‌ماند. اتصال‌های خراب موجود هم با آپدیت خودشان خوب می‌شوند و با کد ذخیره‌شده دوباره join می‌زنند (کد قبلی مصرف نشده؛ اگر منقضی شده باشد پیام فارسی روشن برای کد تازه می‌آید). `status` و خروجی‌های نصاب دیگر مسیر مخفی ادمین مشتری را چاپ نمی‌کنند و صفحهٔ کد اتصال هر دو پنل آدرس پنل را فقط به شکل origin نشان می‌دهد.
- دستور نصب نود همان قبلی است و عوض نشده؛ نود خراب با همان دستور قبلی آپدیت شود تا خودش وصل شود.

v1.0.39: HTTPS for the server IP. In IP mode (--ip or empty domain) the server panel automatically obtains a Let's Encrypt "shortlived" certificate (~160 hours) for the server's public IP over HTTP-01 and serves https://<IP>:<panel-port> with no browser warning, renewing automatically from half-life and hot-swapping without a manual restart. Issuance failure (closed port 80, private/NAT address, CA rate limit) never takes the panel down: it stays on plain HTTP, shows the Persian cause and fix in Settings → Certificates and `rmd status`, retries with backoff, and switches live to HTTPS the moment an attempt lands. Existing IP installs get a certificate on update. With the default node enabled the challenge is answered by the relay's port 80; with it disabled the panel briefly listens on port 80 for the challenge only, so renewal works panel-only. Telegram limits are stated honestly: the bot webhook on https://IP connects only on panel ports 443/80/88/8443 (Telegram's own whitelist); the mini app and online payment activate with the IP certificate but Telegram may reject a mini app on an IP host — a real domain remains the reliable option. The installer prints the HTTPS address and certificate status at the end of an IP install and in --show-info. Node join fix: a panel address pasted from the browser (hidden admin path + /ui, custom port) is normalized to its origin by the installer and the node client, so join hits /api/node/join at the panel root instead of 404ing into error state; already-broken installs self-heal on update and retry join with the stored code (never consumed; an expired code now gets a clear Persian message to issue a fresh one), status/installer output no longer prints the customer's hidden admin path, and both panels' join-code pages show the panel address as origin only. The node install command is unchanged — update a broken node with the same command and it connects itself.

# RMD PANEL v1.0.38

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.0.38

- **نود پیش‌فرض داخلی پنل سرور**: موتور DNS و رلهٔ خود پنل از نصب اول (و با مهاجرت در نصب‌های موجود) در قسمت «نودها» با برچسب «پیش‌فرض/داخلی»، وضعیت آنلاین/آفلاین و آمار واقعی دیده می‌شود و در فرم کاربر مثل بقیهٔ نودها قابل انتخاب است. **قابل حذف نیست** (رابط دکمهٔ حذف ندارد و API حذف را با خطای روشن رد می‌کند) ولی **قابل غیرفعال‌کردن است**: با هشدار و ذکر تعداد کاربر فعال، موتور DNS و رلهٔ داخلی واقعاً متوقف و پورت‌های 53/80/443 (و 853/8443) آزاد می‌شوند تا فقط پنل روی سرور بماند و نود جدا نصب شود؛ خود پنل وب بالا می‌ماند. فعال‌کردن دوباره موتور را برمی‌گرداند و اگر پورت اشغال باشد خطای روشن فارسی می‌دهد. وضعیت غیرفعال بعد از ری‌استارت و آپدیت حفظ می‌شود؛ نصب‌کننده فقط با `--with-node`/`--without-node` صریح آن را عوض می‌کند و `rmd status` وضعیتش را نشان می‌دهد.
- **لاگ زندهٔ کوئری در پنل هاست (و سرور)**: نودها کوئری‌های اخیر را در heartbeat گزارش می‌کنند و مدیر در قسمت نودها لاگ واقعی را می‌بیند (نمایش زنده با رفرش خودکار)؛ فقط برای مدیر، نه نماینده و نه خریدار.
- **مدیریت DoH/DoT از راه نود در هر دو پنل**: نود وضعیت واقعی شنونده‌های DoH/DoT، نبود گواهی، خطا و انقضای گواهی را گزارش می‌کند و مدیر از پنل فعال/غیرفعالشان می‌کند؛ تغییر در heartbeat بعدی (حداکثر حدود ۳۰ ثانیه وقتی نود آنلاین است) روی خود نود اعمال و پورتش آزاد/بسته می‌شود.
- **ACME روی خود نود**: مدیر دامنه را در پنل می‌دهد و صدور/تمدید گواهی DoH/DoT روی خود نود با پاسخ HTTP-01 از پورت ۸۰ همان نود انجام می‌شود و وضعیتش در پنل دیده می‌شود؛ هاست اشتراکی نمی‌تواند چالش دامنهٔ نود را پاسخ دهد.
- **LDAP در پنل هاست** (همان مدل سرور): ورود دایرکتوری فقط برای مدیر اصلی، حالت‌های محلی/LDAP/هر دو، رمز Bind رمزنگاری‌شده و TOTP همچنان برقرار؛ دایرکتوری باید از هاست روی 389/636 در دسترس باشد.
- محدودیت فیزیکی هاست اشتراکی سر جایش است: موتور DNS روی پورت ۵۳ روی هاست اشتراکی اجرا نمی‌شود؛ معادل واقعی‌اش نود جدا و مدیریت/مشاهدهٔ کامل آن از پنل هاست است (لاگ، DoH/DoT و ACME بالا).
- دستور نصب نود همان قبلی است و عوض نشده.

v1.0.38: the server panel's built-in default node — its own DNS engine + SNI relay now appears in Nodes from first install (migrated on existing installs) labelled default/internal with real status/stats and selectable in the user form; it cannot be deleted (no UI button, API refuses with a clear error) but can be disabled with an active-user warning, really stopping the engine and freeing 53/80/443 (plus 853/8443) so only the panel stays and a separate node can be installed, while the web panel stays up; re-enabling restores it with a clear Persian error on busy ports, and the disabled state persists across restarts/updates (installer only changes it on explicit --with-node/--without-node; `rmd status` shows it). Live query log in the host (and server) panel from node heartbeat reports, admin-only. DoH/DoT status + enable/disable from both panels, synced to the node on its next heartbeat. ACME issuance/renewal on the node itself, requested and observed from the panel. LDAP sign-in in the host panel mirroring the server (primary admin only, local/LDAP/both, encrypted bind password, TOTP kept). The node install command is unchanged.

پنل اوپن‌سورس DNS فقط گیمینگ، با نود، نماینده و ربات فروش تلگرام.

## تازه‌های v1.0.37

- **ویرایش کامل کلید API و وبهوک در رابط کاربری هر دو پنل**: کلید (نام، scopeها، سقف نرخ و در هاست فعال/غیرفعال و انقضا) و وبهوک (نام، URL، رویدادها، فعال/غیرفعال و secret تازه) مستقیم از پنل ویرایش می‌شوند؛ ساخت/فهرست/لغو/چرخش/تست ping و لاگ تحویل مثل قبل کار می‌کند.
- **قالب استاندارد پاسخ برای همهٔ endpointها**: با هدر `X-RMD-Envelope: 1` (یا `?envelope=1`) همهٔ مسیرهای API هر دو پنل — قدیمی و جدید، موفق و خطا — پاسخ `{ok:true,data:...}` و خطای `{ok:false,error:{code,message}}` می‌دهند؛ بدون هدر، قرارداد قبلی دقیقاً حفظ شده و ربات‌های فعلی نمی‌شکنند. در مستندات فارسی/انگلیسی، OpenAPI و صفحهٔ مستندات داخل پنل توضیح داده شده است.
- هم‌سطح‌سازی هاست و سرور: رویدادهای `node.online`/`node.offline` در پنل هاست هم ارسال می‌شوند؛ در سرور `GET /api-keys/{id}`، لغو با `POST /api-keys/{id}/revoke`، چرخش secret وبهوک و `GET /api/v2/stats` اضافه شد.
- دستور نصب نود همان قبلی است و عوض نشده.

v1.0.37: full API-key and webhook editing in both panels' UI (key name/scopes/rate, host also enabled/expiry; webhook name/URL/events/enabled/secret), the standard `{ok:true,data}` / `{ok:false,error:{code,message}}` envelope on EVERY endpoint of both panels via opt-in header `X-RMD-Envelope: 1` (or `?envelope=1`) with the legacy contract unchanged by default, host `node.online`/`node.offline` webhook events, and server `GET /api-keys/{id}`, `POST /api-keys/{id}/revoke`, webhook `rotate-secret` and `GET /api/v2/stats`. The node install command is unchanged.

## تازه‌های v1.0.36

- **API عمومی کامل هر دو پنل** برای ربات جدا و اتصال سایت: کلیدهای چندگانه با scope و لغو و چرخش، rate limit، کاربران/نودها/نماینده‌ها/کیف پول/سفارش‌ها/تیکت‌ها/پلن‌ها، پاسخ و خطای استاندارد و idempotency عملیات پولی. مستندات فارسی و انگلیسی در ریپو و داخل پنل (`/api/v1/docs` و OpenAPI) با مثال آمادهٔ curl و Python و Node و PHP.
- **وبهوک رویدادها** با امضای HMAC، retry و لاگ تحویل در هر دو پنل.
- هر ۱۵ درگاه در پنل سرور صفحهٔ وب جدا دارند؛ اختصاص تم و تم‌های مجاز هر نماینده در هر دو پنل و اعمال در ساب نماینده بدون نشت برند مستر.
- دستور نصب نود همان قبلی است و عوض نشده.

v1.0.36: full public API on both panels for your own bot or website (scoped keys with revoke/rotate, rate limits, clients/nodes/resellers/wallet/orders/tickets/plans, standard responses, idempotent money operations), signed event webhooks with retry and delivery logs, FA/EN docs in repo and in-panel (OpenAPI) with curl/Python/Node/PHP examples, a web settings page for all 15 gateways on the server panel, and per-reseller theme assignment. The node install command is unchanged.

## تازه‌های v1.0.35

- پنل کلاسیک سرور کامل برداشته شد؛ همه قابلیت‌هایش (نمودار QPS و کوئری‌های اخیر داشبورد، Diagnostics/Flush/ریست runtime، توکن‌های DoH، لوگوی پورتال، حذف توکن ربات، اسنیپت API v2، راهنمای فارسی، مودال رمز ضعیف، خروج با باطل‌کردن نشست، اسلاگ کاربر و انتخاب همه سیاست‌ها) به پنل React منتقل شدند. لینک‌های قدیمی `/dash/...` به معادل React ریدایرکت می‌شوند.
- سایدبار پنل سرور دقیقاً مثل پنل هاست شد: تنظیمات آکاردئونی، تم‌های اشتراک (۱۲ تم آماده + وارد کردن تم) و «پنل تحت وب ربات» با همان سه گروه و ۲۷ بخش هاست — هر بخش صفحه واقعی خودش را دارد و روی ربات و مینی‌اپ اثر می‌گذارد.
- دستور نصب نود همان قبلی است و عوض نشده.

v1.0.35: the classic server dashboard is removed; every capability moved into the React panel, whose sidebar now matches the host panel exactly (settings accordion, subscription themes, and the full 27-page bot web panel wired to the bot and mini app). Old `/dash/...` links redirect to the React equivalent. The node install command is unchanged.

## تازه‌های v1.0.34

- ۱۰ درگاه پرداخت تازه در پنل سرور (کیوب‌پی، بلوپال، واریزا، آبان گیت‌وی، ناوپیمنتس، پلیسیو، اطلس‌پی، ریالیت، تترامیناتور، رسیدش) کنار درگاه‌های قبلی و کارت‌به‌کارت.
- پرداخت ترکیبی در هر دو پنل هاست و سرور: بخشی از کیف پول، باقی‌مانده آنلاین یا کارت‌به‌کارت، با نمایش روشن سهم‌ها.
- پنل سرور: نماینده و صورتحساب PAYG (ثابت + کاربر فعال)، فروش پنل از ربات مستر و مینی‌اپ، و مدیریت نودهای master.
- دستور نصب نود همان قبلی است و عوض نشده.

v1.0.34: 10 new payment gateways on the server panel, split wallet+online/card payments on both host and server panels, and resellers with PAYG billing, panel sales (master bot + mini app) and master-node management on the server panel. The node install command is unchanged.

## نصب پنل روی سرور

روی سرور اوبونتو یا دبیان این دو دستور را بزنید:

```bash
curl -fsSL https://github.com/RMDxRambod/RMD-Panel/releases/latest/download/install-rmd-panel.sh -o install-rmd-panel.sh
sudo bash install-rmd-panel.sh --ip   # no domain: HTTP on server IP
# or, with your real domain (A record -> server IP, port 80 open first):
sudo bash install-rmd-panel.sh --domain panel.<your-real-domain>
```

در پایان نصب، آدرس کامل پنل، نام کاربری `admin` و رمز داخل یک باکس واضح چاپ می‌شود. برای دیدن دوبارهٔ همان اطلاعات:

```bash
sudo bash install-rmd-panel.sh --show-info
```

## نصب پنل روی هاست

۱. فایل زیر را از همین صفحه دانلود کنید:

```text
RMD-PANEL-Host-cPanel.zip
```

۲. فایل را در هاست، بیرون از پوشهٔ اصلی سایت، از حالت فشرده خارج کنید.

۳. در هاست یک برنامهٔ پایتون بسازید و آن را به پوشهٔ زیر وصل کنید:

```text
panel-host
```

۴. آموزش قدم‌به‌قدم نصب روی هاست در فایل زیر است:

```text
panel-host/README.fa.md
```

## نصب نود

۱. از پنل کد اتصال یک‌بارمصرف بگیرید.

۲. روی سرور نود این دستورها را بزنید:

```bash
curl -fsSL https://github.com/RMDxRambod/RMD-Panel/releases/latest/download/install-rmd-node.sh -o install-rmd-node.sh
sudo bash install-rmd-node.sh preflight
sudo bash install-rmd-node.sh install
```

در نصب نود اول اسم نود (مثل `host`، بدون فاصله)، بعد آدرس پنل همان مشتری و کد اتصال همان مشتری پرسیده می‌شود. اسم نامعتبر دوباره پرسیده می‌شود و هیچ خطایی خاموش تمام نمی‌شود؛ هر توقف پیام فارسی روشن دارد.

۳. در پایان، نود را داخل پنل تأیید کنید.

روی یک سرور می‌شود چند نود برای مشتری‌های جدا ساخت؛ هر نود اسم، آدرس پنل، کد اتصال و کلید خودش را دارد و فقط به پنل همان مشتری وصل می‌شود. درگاه فقط پورت‌های مشترک را نگه می‌دارد.

برای دیدن مصرف، روی سرور نود این دستور را بزنید؛ لیست نودها شماره‌دار می‌آید و با واردکردن شماره، مصرف همان نود دیده می‌شود:

```bash
sudo bash install-rmd-node.sh usage
```

## فایل‌های این نسخه

- نصب‌کنندهٔ پنل
- نصب‌کنندهٔ نود
- فایل اجرایی لینوکس برای دو معماری
- پکیج نصب روی هاست
- سه آموزش فارسی: هاست، سرور و نصاب نود
- فایل بررسی سالم‌بودن دانلودها

قبل از آپگرید حتماً بکاپ بگیرید.

## حمایت

تتر روی شبکهٔ زیر:

```text
TRC20
TSbcBbpcTiHtXUKNifQZf3e6Mua5dT2Tvm
```

---

Open-source gaming-only DNS panel with nodes, resellers and Telegram
sales bots. Install the panel on a VPS with `install-rmd-panel.sh`,
on a cPanel host with `RMD-PANEL-Host-cPanel.zip`, and nodes with
`install-rmd-node.sh` (preflight first, then install, then approve in
the panel). Back up before upgrading. Support: USDT on TRC20 to the
address above.
