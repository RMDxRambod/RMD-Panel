# نصب RMD PANEL

ریلیزها در <https://github.com/RMDxRambod/RMD-Panel/releases/latest>
منتشر می‌شوند و دقیقاً این فایل‌ها را دارند:
`install-rmd-panel.sh`، `install-rmd-node.sh`، `rmd.sh`،
`panel-version.json`، `rmd-panel-linux-amd64`،
`rmd-panel-linux-arm64`، `RMD-PANEL-Host-cPanel.zip` و
`SHA256SUMS.txt`. باینری ویندوز/مک و باندل آفلاین وجود ندارد.

## پنل سرور (لینوکس amd64/arm64، systemd، root)

با دامنهٔ واقعی:

```bash
curl -fsSL https://github.com/RMDxRambod/RMD-Panel/releases/latest/download/install-rmd-panel.sh -o install-rmd-panel.sh
sudo bash install-rmd-panel.sh --domain panel.<your-real-domain>
```

یا حالت IP (بدون دامنه):

```bash
curl -fsSL https://github.com/RMDxRambod/RMD-Panel/releases/latest/download/install-rmd-panel.sh -o install-rmd-panel.sh
sudo bash install-rmd-panel.sh --ip
```

پایان نصب، آدرس کامل پنل و نام کاربری `admin` و رمز در باکس واضح
چاپ می‌شود؛ با `sudo bash install-rmd-panel.sh --show-info` دوباره
دیده می‌شود. مینی‌اپ تلگرام، وبهوک ربات و HTTPS دامنهٔ واقعی می‌خواهد.

## نود (لینوکس، systemd، root)

```bash
curl -fsSL https://github.com/RMDxRambod/RMD-Panel/releases/latest/download/install-rmd-node.sh | sudo bash -s -- install
```

نصاب فقط اسم نود را می‌پرسد (خالی یعنی `node1`). پورت‌های 53
(UDP+TCP) و 80 و 443 باید آزاد باشند؛ DoH/DoT پورت‌های 8443/853 را
هم می‌خواهد.

## هاست اشتراکی (cPanel)

`RMD-PANEL-Host-cPanel.zip` را از آخرین ریلیز بگیرید، در پوشهٔ اپ
ساب‌دامین پنل استخراج کنید و اپ پایتون را روی `passenger_wsgi.py`
بگذارید. آپدیت‌های بعدی از داخل خود پنل (تنظیمات ← آپدیت پنل) با
چک‌سام ریلیز رسمی انجام می‌شود.
