# RMD PANEL

پنل اوپن‌سورس DNS **فقط گیمینگ** با نود، نماینده و ربات فروش تلگرام.

## نصب پنل — VPS اوبونتو/دبیان

```bash
curl -fsSL https://github.com/RMDxRambod/RMD-Panel/releases/latest/download/install-rmd-panel.sh -o install-rmd-panel.sh
sudo bash install-rmd-panel.sh --domain panel.example.com
```

## نصب پنل — هاست cPanel

`RMD-PANEL-Host-cPanel.zip` را از همین ریلیز بگیرید، بیرون از
`public_html` Extract کنید و Python App را به پوشهٔ `panel-host`
وصل کنید. راهنما: `panel-host/README.fa.md`

## نصب نود

از پنل کد اتصال یک‌بارمصرف بگیرید، بعد روی سرور نود:

```bash
curl -fsSL https://github.com/RMDxRambod/RMD-Panel/releases/latest/download/install-rmd-node.sh -o install-rmd-node.sh
sudo bash install-rmd-node.sh preflight --name node-1
sudo bash install-rmd-node.sh install --name node-1
```

در پایان نود را داخل پنل تأیید کنید.

## فایل‌های این ریلیز

نصب‌کنندهٔ پنل و نود، باینری لینوکس amd64/arm64، پکیج هاست
cPanel و `SHA256SUMS.txt`. قبل از آپگرید بکاپ بگیرید.

## حمایت

USDT روی شبکهٔ **TRC20**:

```text
TSbcBbpcTiHtXUKNifQZf3e6Mua5dT2Tvm
```

---

Open-source **gaming-only** DNS panel with nodes, resellers and
Telegram sales bots. Install the panel on a VPS with
`install-rmd-panel.sh`, on a cPanel host with
`RMD-PANEL-Host-cPanel.zip`, and nodes with
`install-rmd-node.sh` (preflight first, then install, then approve
in the panel). Back up before upgrading. Support: USDT on TRC20
to the address above.
