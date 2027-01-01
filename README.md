<p align="center">
  <img src="docs/assets/readme/banner.png" alt="RMD PANEL — Gaming DNS panel with nodes, resellers & Telegram sales bots" width="100%">
</p>

<p align="center" dir="ltr">
  <a href="README.md"><strong>EN · English</strong></a> &nbsp;|&nbsp;
  <a href="README-fa.md"><strong>FA · فارسی</strong></a>
</p>

<p align="center">
  <img src="docs/assets/readme/badges/license.svg" alt="AGPL-3.0">
  <img src="docs/assets/readme/badges/go.svg" alt="Go 1.26">
  <img src="docs/assets/readme/badges/python.svg" alt="Python">
  <img src="docs/assets/readme/badges/linux.svg" alt="Linux amd64/arm64">
  <img src="docs/assets/readme/badges/telegram.svg" alt="Telegram bots">
  <img src="docs/assets/readme/badges/status.svg" alt="Beta">
</p>

<h1 align="center">RMD PANEL</h1>

<p align="center">
  <strong>Gaming DNS panel with nodes, resellers & Telegram sales bots</strong><br>
  Install one panel on your own host or server, join node servers with a one-time code,<br>
  sell gaming DNS plans, and let resellers run their own shop inside your panel.
</p>

<p align="center">
  <a href="#-quick-start">🚀 Quick start</a> ·
  <a href="#-screenshots">📸 Screenshots</a> ·
  <a href="#-features">✨ Features</a> ·
  <a href="#-architecture">🏗️ Architecture</a> ·
  <a href="#-faq">❓ FAQ</a> ·
  <a href="https://github.com/RMDxRambod/RMD-Panel/releases">📦 Releases</a>
</p>

---

## 🟢⚡ Ready RMD node? Get it from **Rebecca Lorna** ⚡🟢

<p align="center">
  <a href="https://t.me/Rebecca_Lorna_Bot">
    <img src="docs/assets/readme/badges/lorna-node.svg" alt="Buy a ready RMD node from Rebecca Lorna — @Rebecca_Lorna_Bot" width="520">
  </a>
</p>

> ### 🚀 Don't want to set up a node server yourself?
> **Buy a ready-to-use RMD node from Lorna (Rebecca Lorna)** and connect it to your panel with your panel address + one-time join code.
>
> | 🤖 **Node shop bot** | 📣 **Channel** |
> |---|---|
> | **[👉 @Rebecca_Lorna_Bot — buy a ready RMD node](https://t.me/Rebecca_Lorna_Bot)** | **[👉 t.me/rebeccalorna](https://t.me/rebeccalorna)** |
>
> Pick a node in the bot, send your RMD panel address and join code, approve the node in your panel — done. Current offers, locations and prices are shown inside the bot.


---

## 📑 Table of contents

- [Why RMD PANEL?](#-why-rmd-panel)
- [Screenshots](#-screenshots)
- [Architecture](#-architecture)
- [Features](#-features)
- [Plans](#-plans)
- [Nodes & preflight](#-nodes--preflight)
- [Resellers — two node modes](#-resellers--two-node-modes)
- [Telegram sales bots](#-telegram-sales-bots)
- [Subscription themes & template import](#-subscription-themes--template-import)
- [Quick start](#-quick-start)
- [Install the panel](#-install-the-panel)
- [Install a node](#-install-a-node)
- [Update](#-update)
- [Backup](#-backup)
- [Security](#-security)
- [DNS limits — and how this differs from a VPN](#-dns-limits--and-how-this-differs-from-a-vpn)
- [FAQ](#-faq)
- [Contributing](#-contributing)
- [Support the project](#-support-the-project)
- [License](#-license)

---

## 💡 Why RMD PANEL?

Most gaming DNS setups are a pile of scripts: one server, manual users, no resellers, no shop.
RMD PANEL turns that into a product you can actually operate:

| | |
|---|---|
| 🧩 **One panel, everything inside** | Users, nodes, resellers, orders, sales bots, themes and settings — one unified master panel. No separate customer panel, no activation key, no domain/IP lock. |
| 🖥️ **Nodes that join safely** | A node installer with a read-only **preflight** checks ports 53/80/443 before touching anything, so it can sit next to other panels, Sanaei/3x-ui and services without breaking them. |
| 👥 **Real resellers** | Isolated **Pay-as-you-go** reseller panels with their own panel wallet, allowed plans/nodes, their own subscription domain & theme, and their own Telegram sales bot. |
| 🤖 **Sales built in** | Main bot sells DNS subscriptions and **Pay-as-you-go reseller panels**; every reseller gets their own bot. Card-to-card payment with receipt + manual approval, automatic delivery. |
| 🎨 **Subscription pages people like** | 12 built-in theme families, live preview, custom themes, and a subscription-template converter. |
| 🌍 **Persian & English** | Full FA/EN UI, RTL/LTR, self-hosted Vazirmatn font, responsive down to 320px. |
| 🔓 **Fully open source** | AGPL-3.0. Run your own panel, your own nodes, your own shop. |

> [!NOTE]
> RMD PANEL is a **gaming DNS panel**, not a full VPN.
> Users only set a DNS address on their console, phone, PC or router — no client app.
> Read [the limits section](#-dns-limits--and-how-this-differs-from-a-vpn) before you sell it as something it is not.

---

## 📸 Screenshots

<p align="center">
  <img src="docs/assets/readme/panel-dashboard.png" alt="RMD PANEL dashboard" width="880"><br>
  <sub><b>Master panel</b> — dashboard, nodes, users, resellers, DNS sales and settings in one place.</sub>
</p>

<table>
  <tr>
    <td align="center" width="33%">
      <img src="docs/assets/readme/nodes.png" alt="Nodes" width="260"><br>
      <sub><b>Nodes</b> — join with a one-time code, approve in the panel.</sub>
    </td>
    <td align="center" width="33%">
      <img src="docs/assets/readme/reseller.png" alt="Reseller panel" width="260"><br>
      <sub><b>Reseller panel</b> — only their own users, plans and nodes.</sub>
    </td>
    <td align="center" width="33%">
      <img src="docs/assets/readme/themes.png" alt="Subscription themes" width="260"><br>
      <sub><b>Themes</b> — built-in gallery + template import.</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="33%">
      <img src="docs/assets/readme/subscription.png" alt="Subscription page" width="260"><br>
      <sub><b>Subscription page</b> — status, quota, DNS, IP registration.</sub>
    </td>
    <td align="center" width="33%">
      <img src="docs/assets/readme/subscription-gaming.png" alt="Gaming neon subscription theme" width="260"><br>
      <sub><b>Gaming neon</b> — one of 12 theme families.</sub>
    </td>
    <td align="center" width="33%">
      <img src="docs/assets/readme/banner.png" alt="RMD PANEL" width="260"><br>
      <sub><b>RMD PANEL</b> — black neon, Vazirmatn, FA/EN.</sub>
    </td>
  </tr>
</table>

---

## 🏗️ Architecture

One panel manages everything. Nodes connect **outbound** to the panel — no inbound
management port is opened on node servers. End users only talk DNS/HTTP/HTTPS to a node.

For selected domains only, DNS sends the user to a node, and the connection continues from there to the real destination.

```mermaid
flowchart TB
    subgraph Panel["🖥️ RMD PANEL — your host / server"]
        Admin["Admin panel"]
        Reseller["Reseller panels<br/>(isolated)"]
        Bots["Telegram sales bots<br/>(main + per-reseller)"]
        DB[("Users · plans · orders<br/>nodes · themes")]
        Admin --- DB
        Reseller --- DB
        Bots --- DB
    end

    subgraph Nodes["🌐 Node servers"]
        N1["Node A<br/>DNS 53 · HTTP 80 · SNI 443"]
        N2["Node B / gateway<br/>separate panel connections, shared ports"]
        N3["Reseller's own node"]
    end

    User["🎮 Console · phone · PC · router<br/>sets DNS only"] -->|DNS + TCP/SNI| N1
    User --> N2
    N1 -.->|outbound join + heartbeat<br/>one-time code, admin approval| Panel
    N2 -.->|outbound| Panel
    N3 -.->|outbound| Panel
    Buyer["🛒 Buyer on Telegram"] --> Bots
    Bots -->|subscription link + IP password| Buyer
```

**How a subscription works**

1. Admin or reseller creates a user (plan, duration, traffic cap, client/IP cap) — or a buyer purchases it in a Telegram bot.
2. The buyer gets a **subscription link** and an **IP-registration password**.
3. On the subscription page they tap **“Register my IP”**, enter the password, and set the shown DNS addresses on their device.
4. For selected domains, DNS answers with the node IP and the TCP/TLS connection is relayed by the node to the real destination. TLS stays end-to-end between the user and the destination.

---

## ✨ Features

### Panel
- Single unified master panel: dashboard, nodes, users, resellers, orders, DNS sales, settings.
- Separate sign-in domain for resellers; admin and reseller sessions never mix.
- FA/EN, RTL/LTR, self-hosted Vazirmatn, responsive (320–1440px), black-neon UI.
- Users with plan, expiry, traffic quota and **client count = number of registrable IPs**.
- Full-copy subscription link + IP-registration password with copy / regenerate.

### Nodes
- One-time, short-lived join code + admin approval; outbound-only management.
- Read-only **preflight** for OS, arch, IPs and ports 53/80/443 — conflicts stop the install *before* any change.
- Safe next to other panels / Sanaei/3x-ui: no stopping other services, no firewall flush (with DoH/DoT on, only inbound TCP 853/8443 rules are added idempotently), no Docker prune, no global sysctl changes.
- Multiple nodes on one gateway IP, or a dedicated IP per node. Every customer has their own panel, join code, key/credential and data; the gateway only shares ports 53/80/443.
- Per-instance user, folders, config, logs and systemd unit; resource limits; rollback of its own files only.
- Heartbeat, health (CPU/RAM/disk), usage reporting, versioned config sync, credential rotation/revocation.
- Staged node updates with checksum, health check and automatic rollback.

### Resellers
- Isolated accounts: own users, orders, revenue, caps, allowed plans and allowed nodes.
- **Two node modes** (see below): master nodes, or the reseller's own node.
- Own subscription domain (CNAME/TXT guide + connection check) and own theme.
- Sectioned settings: profile/brand, theme, domain, sales bot, prices, bot texts, security, stats.
- Admin can lock/reset a reseller's theme and domain, and revoke their session.

### Sales
- Main Telegram bot: sells DNS subscriptions **and** reseller accounts; reseller panels are created with no upfront fee and charged per minute from their panel wallet (fixed panel fee + per active user, an optional per-panel user cap — 0 = unlimited — and 1–5 devices per user).
- Per-reseller Telegram bot for their own users.
- Card-to-card by default (receipt upload, manual approval), optional seller-configured online gateways, wallet and split wallet+online/card payments with the shares shown before paying, order codes, rejection reasons, re-upload, trials, renewals, expiry reminders, FAQ, rules acceptance.
- No buyer name or phone number is collected. Webhooks register themselves — no manual cron.
- **Telegram Mini App** (Persian, mobile-first, black/neon) in both bots: server status (online/offline), buy/renew gaming DNS, free trial, my subscriptions (link, IP registration), buyer wallet + charge, discount/gift codes, referral, support tickets, rules & FAQ; the main bot's Mini App also sells the Pay-as-you-go panel and charges its panel wallet, while reseller Mini Apps can never sell panels (enforced server-side). Login is validated server-side from Telegram initData; enable/disable and button text are configurable in the bot web panel and in-bot admin. The buyer menu also has a DNS setup guide; bot statistics support all/last-hour/today/yesterday/current-month/previous-month/specific-date windows with conversion and revenue forecast. Plan categories, card-to-card cashback, manual/no-review/timed-auto card receipt approval, card visibility after first payment, user filters and bulk wallet/DNS actions, departmental support, editable guides, topic-based report groups, a feature centre, antispam/section reactions and same-bot wallet transfers are coordinated across the bot, bot web panel and Mini App.
- Bot web panel: 14-day sales dashboard with chart, finance report by product/payment method, bulk order approve/reject, bulk plan price change, ticket filter and buyer summary.

### Subscription page
- Status, plan, expiry, quota ring, DNS addresses with copy buttons, current/registered IPs.
- Step-by-step setup guide for console / phone / PC / router — no ports or jargon for buyers.
- IP registration with password, per-account IP cap, clear “cap full” messaging.

---

## 🎮 Plans

One built-in plan profile — gaming only. The admin controls whether each
reseller may sell it, and the panel + bots enforce it server-side.

| Plan | What it opens |
|---|---|
| 🎮 **Gaming** | 17 gaming categories: Riot/Valorant, Epic/Fortnite, Steam/CS2, PUBG, Call of Duty, Supercell, EA, Blizzard, Ubisoft, Rockstar, Xbox, PlayStation, Roblox, Shooters Extra, Anime/Gacha, Sports/Racing, Co-op/Survival |

Always locked in the gaming plan (heavy or risky traffic): cloud gaming (GeForce NOW),
AI, Dev403, Downloads, AdBlock, FamilySafe. Category rules sync from the panel to
nodes without a restart.

---

## 🖥️ Nodes & preflight

A node serves end users on the standard ports — there is no “random DNS port”:

| Port | Use |
|---|---|
| **53** UDP/TCP | DNS — consoles, routers and phones only ever ask port 53 |
| **443** TCP | HTTPS / SNI relay — games and services connect here |
| **80** TCP | HTTP and checks |

Before changing anything, the installer runs a **read-only preflight**: OS, architecture,
server IPs, resources, and who owns 53/80/443 on the chosen IP.

- Ports free → install proceeds, bound to that exact IP only.
- 443 or 53 taken by another service (common on config-selling servers) → install stops with a clear report. Use a dedicated IP. If an RMD gateway already owns that IP, a fresh install adds a separate connection to it with that customer's own panel address and join code.
- Other services are never stopped, restarted or reconfigured.

Multiple nodes on one server — run install once per node; each time it
asks for the node name, that customer's panel address and that
customer's join code, and adds it as a separate connection to the
existing gateway. The second node never joins the first customer's panel:

```bash
sudo bash install-rmd-node.sh install
sudo bash install-rmd-node.sh install
```

Each connection is fully separate (panel, join code, key/credential,
data and usage). On a single IP the gateway only shares 53/80/443;
traffic is routed by the user's registered IP and requested domain.

---

## 👥 Resellers — two node modes

When creating a reseller, the admin picks one of two modes:

| Mode | How it works |
|---|---|
| **Master nodes** | The reseller sells on the operator's nodes. Admin chooses exactly which nodes and plans are allowed. |
| **Reseller's own node** | The reseller generates a join code in their own panel, runs the node installer on their server, and their users run on their node. Admin still sees and can disable the node. |

Either way the reseller only ever sees their own users, orders and revenue —
never the admin's or another reseller's data.

**User cap per reseller panel.** Besides the panel duration/expiry, every
reseller panel can have a maximum number of users (`max_users`, **0 =
unlimited**). The cap also applies to Pay-as-you-go panels. Set the default
for panels sold from the bot under **Bot web panel → Panel sales → "User cap
per sold panel (0 = unlimited)"** (also in **Resellers → Pay-as-you-go panel
sales**), and override it per reseller in **Resellers → Edit reseller →
"User cap (0 = unlimited)"**; the reseller list shows current usage against
the cap (for example "3 of 10 users"). On the host panel, each reseller sale
offer carries its own `max_users` next to its duration. The free panel trial
is **1 day / 5 users** by default (duration and user cap are configurable
next to each other in the bot web panel). Renewing or re-buying a panel
updates the cap to the newly purchased offer's cap, and deleting a user
frees a slot immediately.

---

## 🤖 Telegram sales bots

- **Main bot** — sells DNS subscriptions and reseller accounts; the panel is created with no upfront fee, credentials are delivered, and the owner charges the panel wallet to activate users.
- **Reseller bots** — each reseller configures token, card, prices, texts, rules and support from their own panel.
- Flow: rules acceptance → plan → duration → order summary → payment method (card-to-card by default, optional seller-configured gateways — Zarinpal, Tronado, TonPay, CubePay, BluPal, Variza, AbanGateway, NOWPayments, Plisio, AtlasPay, Rialit, Tetraminator, Residesh, a secure custom API gateway and a payment connector — or wallet balance, with discount codes) → manual receipt approval or automatic gateway verification → automatic delivery of subscription link + IP password. Wallet top-up, referral commission and support tickets live in the same panel; there is no separate admin panel. The main bot sells both subscriptions and reseller panels from one Buy button, with a sell mode (both/subscription only/panel only), separate maintenance pauses, a panel sales cap with a plain remaining-slots alert, a configurable minimum bot-wallet balance for panel creation (moved into the new panel wallet), temporary panel disable/re-enable, Pay-as-you-go panel pricing (display DNS price, fixed hourly fee, per-active-user hourly fee, minimum panel-wallet charge — all set in the master panel), a free 1-day/5-user panel trial, panel-wallet charging from the bot and the reseller web panel, gift codes, subscription details/redelivery and opt-in auto-renewal from the buyer wallet and separate broadcasts, managed from the bot web panel inside the same panel and from the bot admin menu; reseller bots never sell panels. The in-bot admin menu is sectioned into donations, stats, a real sales-readiness checklist, panels & servers, finance, shop settings, users, guides, support, channel/broadcast and technical settings.
- Renewals work exactly like purchases; expiry reminders include a renew button.
- Expired resellers' bots switch off automatically. Blocked users cannot bypass via another bot path.

---

## 🎨 Subscription themes & template import

Two separate sections in the panel, for admin and resellers:

1. **Built-in templates** — 12 real theme families (Liquid Glass dark/light, tabbed dashboard, gaming neon, minimal white, terminal, live clock/calendar, big status card, sidebar + mobile bottom nav, ocean wave, black-gold, pink neon) with live preview and one-click activation.
2. **Import subscription templates** — upload HTML/ZIP or paste a GitHub link; variables (user, quota, expiry, status, subscription link…) are converted to RMD data (plan, DNS addresses, IP registration…), with preview before activation, panel-wide or reseller-only scope, and one-click return to a built-in theme.

Imported templates are sanitized: external scripts are not executed, unsafe
requests are stripped, and a reseller's theme only affects their own users.
Only bundle third-party themes in your own fork if their license allows it —
users can always import a theme themselves.

---

## 🚀 Quick start

1. **Install the panel** on a VPS (Ubuntu/Debian) or cPanel host.
2. **Add a node**: panel → Nodes → Add → copy the one-time join code.
3. **Run the node installer** on the node server and paste the code; approve the node in the panel.
4. **Create a user** (or a reseller, or turn on a sales bot) and send the subscription link + IP password.
5. The user registers their IP from the subscription page and sets the DNS on their device. Done. 🎮

---

## 📦 Install the panel

### Ubuntu / Debian VPS (from GitHub)

**Option A — on the server IP, no domain:**

```bash
curl -fsSL https://github.com/RMDxRambod/RMD-Panel/releases/latest/download/install-rmd-panel.sh -o install-rmd-panel.sh
sudo bash install-rmd-panel.sh --ip
```

The panel comes up over HTTP at `http://<server-IP>:<panel-port>` (the
installer prints the full address, `admin` username and password in a clear box; re-show them anytime with `sudo bash install-rmd-panel.sh --show-info`). The Telegram mini-app, bot webhooks
and an HTTPS certificate need a real domain; you can attach one later by
re-running the installer with `--domain`.

**Option B — with your real domain (HTTPS):**

Before installing, point an **A record** for your domain at this server's
IP and keep **port 80 open** so the certificate can be issued. Replace
`<your-real-domain>` with your own domain — example domains such as
`example.com` are rejected by the installer.

```bash
curl -fsSL https://github.com/RMDxRambod/RMD-Panel/releases/latest/download/install-rmd-panel.sh -o install-rmd-panel.sh
sudo bash install-rmd-panel.sh --domain panel.<your-real-domain>
```

The installer downloads the release binary from
[GitHub Releases](https://github.com/RMDxRambod/RMD-Panel/releases),
verifies its pinned SHA-256 checksum, and creates a systemd service.
Re-running the same command updates in place with backup + rollback.

### cPanel host

Download `RMD-PANEL-Host-cPanel.zip` from
[Releases](https://github.com/RMDxRambod/RMD-Panel/releases), extract it
outside `public_html`, and create a Python app pointing at it —
step-by-step guide: [panel-host/README.fa.md](panel-host/README.fa.md).

### Build from source

```bash
git clone https://github.com/RMDxRambod/RMD-Panel.git
cd RMD-Panel
go build -trimpath -ldflags="-s -w" -o bin/rmd-panel ./cmd/whiteprivatedns
```

---

## 🖥️ Install a node

Get a one-time join code from the panel first (Nodes → Add), then on the node server:

```bash
curl -fsSL https://github.com/RMDxRambod/RMD-Panel/releases/latest/download/install-rmd-node.sh -o install-rmd-node.sh

# Check ports first — read-only, changes nothing:
sudo bash install-rmd-node.sh preflight

# Install (asks for the node name, panel URL + join code):
sudo bash install-rmd-node.sh install
```

Then approve the node in the panel. Until approval, no end-user service is active.
Full guide: [docs/RMD-NODE-INSTALLER-FA.md](docs/RMD-NODE-INSTALLER-FA.md).

### Reinstall a node (repair, same identity)

If an installed node's files or service are broken but its purchase and
panel connection are intact, reinstall it in place. The buyer only
taps a button: the seller's bot runs this exact command on the node
server, fully non-interactively (no stdin/tty, no prompts, clear
exit code for the bot), targeting exactly that buyer's node:

```bash
# Default: keep the same token/credential (no code, no re-approval):
curl -fsSL https://github.com/RMDxRambod/RMD-Panel/releases/latest/download/install-rmd-node.sh | sudo bash -s -- reinstall --name <node-name> --yes
# Or issue a new token (the old one is revoked; same identity and
# remaining time, still no re-approval):
curl -fsSL https://github.com/RMDxRambod/RMD-Panel/releases/latest/download/install-rmd-node.sh | sudo bash -s -- reinstall --name <node-name> --yes --new-token
```

The binary, systemd service and instance files are installed fresh and
healthy, but the node's identity is preserved: `instance_id`, key,
the connection to the same panel(s), the node name, data, usage,
users and registered IPs. By default the same credential is kept.
With `--new-token`, every approved connection of the instance gets a
fresh credential from its own panel for the same gateway and the old
credential is revoked once the rotation commits (connections that
never joined or are still pending approval are left untouched);
**no new join code is needed, no new registration is created and no
re-approval in the panel is required — so the buyer's remaining
time, quota and usage do not change and no new period starts.** If
issuing the new token fails midway, the whole reinstall rolls back
to the previous node with the previous token still valid, the exit
code is non-zero with a clear Persian message for the bot, and the
buyer is never locked out. The raw token is never printed. `--name` targets exactly one node/instance
(it may be a connection name inside a gateway; the whole gateway
instance is reinstalled and every connection preserved). Without
`--name` a single installed instance is found automatically; with
several instances, a non-interactive run (`--yes` or no terminal)
fails immediately with a clear non-zero exit and the exact
per-node command above — it never shows a selection list or waits
for input. The numbered choice exists only for a human at a
terminal. Before anything changes, the installer backs up the binary,
units, config and data and runs the same read-only port preflight
(53/80/443 taken by another service such as Sanaei/3x-ui stops the
reinstall untouched; ports held by the node itself are fine). If the
new service does not come up or its identity health check fails, the
previous state is restored automatically. If no node is installed on
the server yet, `reinstall` says so and shows the initial install
command instead. Reinstall runs on the node server (by the seller's
bot behind the buyer's button, or manually with the same command);
there is deliberately no panel API/heartbeat trigger for it, so a
binary swap and restart never happen without that explicit run and
local errors such as port conflicts surface in its output/exit code.

Useful commands: `status`, `logs`, `restart`, `update`, `uninstall` — each touches
only that node/instance. For usage, run one command with no node name in it:

```bash
sudo bash install-rmd-node.sh usage
```

A numbered list of nodes appears; pick a number and only that node's
name, online/offline state and today/month/total usage are shown — no
user IP.

---

## 🔄 Update

- **Panel (VPS):** re-run the panel installer; config/data are kept, previous binary is retained, failed updates roll back automatically.
- **Master panel (cPanel):** the master panel itself detects new versions from the official GitHub release and shows an Update button on the dashboard (never on reseller panels). Safe auto-update: official zip download, SHA256 verification, pre-update backup, `panel-data`/settings preserved, rollback on failure. If auto-update is not possible, the update page gives exact manual steps and the official download link.
- **Nodes:** updates are staged from the panel with checksum + health check + automatic rollback; `install-rmd-node.sh update --name <name>` does it manually.
- Binaries and checksums: [GitHub Releases](https://github.com/RMDxRambod/RMD-Panel/releases).

---

## 💾 Backup

- Back up the panel database + config before every update (the VPS installer does this automatically).
- Keep an encrypted copy off-server; test restores on a throwaway install.
- Moving servers needs no unlock: install fresh, restore the backup, re-join nodes if their credentials changed.
- Node instances keep their own data under their own folders; uninstall with `--keep-data` preserves it.

---

## 🔒 Security

- Node management is outbound-only; no inbound management port on node servers.
- Join codes are one-time and short-lived; only credential hashes are stored panel-side; credentials can be rotated/revoked.
- Admin/reseller host separation, host allowlist, host-only cookies, CSRF protection, login rate limiting.
- Server-side enforcement of reseller plan/node allowances — the UI hiding an option is never the only barrier.
- Theme import sanitization (no external script execution), SSRF-safe domain checks, upload validation.
- Pinned SHA-256 checksums in both installers; binaries are static (`CGO_ENABLED=0`), amd64 + arm64.
- Report vulnerabilities privately — see [SECURITY.md](SECURITY.md) and [docs/SECURITY.md](docs/SECURITY.md).

---

## ⚠️ DNS limits — and how this differs from a VPN

Be honest with your users; this is where gaming DNS products usually oversell.

- **It is not a VPN.** Only DNS answers for selected domains point at the node, and the following TCP/TLS connection is relayed. Everything else goes direct.
- **Game UDP traffic goes direct** to the game servers (voice, physics, tick rate). Login, lobby, matchmaking, store and TCP APIs may pass through the node. That means DNS cannot open your NAT type, lower in-match ping, or bypass a region/geo restriction that the game enforces on its UDP leg — do not sell it as doing so; a game whose gameplay UDP is blocked or region-locked on the subscriber's own line stays that way.
- **TLS stays end-to-end** between the user and the real destination; the node relays encrypted bytes.
- **Heavy traffic costs real bandwidth.** Game downloads/updates and cloud gaming through the node will burn server traffic fast — that is why Downloads and GeForce NOW are locked off in plans.
- **DNS itself is tiny**; your server bill comes from relayed TCP data.
- A node needs **53 and 443 free on its IP**. If another service owns 443 on that IP, you need a dedicated IP — no installer magic changes that.
- Whether selling access is legal depends on your jurisdiction and what you open with it. Calling it “DNS” does not change that. You are responsible for how you operate it.

---

## ❓ FAQ

<details>
<summary><b>Do users need an app?</b></summary>

No. They set the DNS addresses from their subscription page on a console, phone, PC or router, and register their IP with the password you gave them.
</details>

<details>
<summary><b>Can a node share a server with other panels / Sanaei?</b></summary>

Yes, if 53/443 are free on the node's IP. The installer preflights first and stops before changing anything on conflict. It never stops or reconfigures other services. If 443 is taken on that IP, use a dedicated IP.
</details>

<details>
<summary><b>How many nodes can one server run?</b></summary>

One gateway per IP shares 53/80/443 between multiple nodes. Each customer has their own panel, join code, key/credential, users and usage; the gateway only shares the ports. With extra IPs, each node can be fully independent.
</details>

<details>
<summary><b>Can resellers use their own server?</b></summary>

Yes — pick “reseller's own node” when creating the reseller. They join their node from their own panel; you approve and can disable it.
</details>

<details>
<summary><b>How do buyers pay?</b></summary>

Card-to-card with a receipt and manual approval in the Telegram bots. No buyer name/phone is collected, and delivery after approval is automatic.
</details>

<details>
<summary><b>Can I import my existing subscription theme?</b></summary>

Yes — Themes → “Import subscription template”: upload HTML/ZIP or a GitHub link, preview, then activate for the whole panel or one reseller. Imported JavaScript is not executed.
</details>


<details>
<summary><b>What does the subscription page show buyers?</b></summary>

Status, plan, expiry, usage, DNS addresses with copy buttons, registered IPs, and a plain step-by-step setup guide — no ports, no SNI, no jargon.
</details>

---

## 🤝 Contributing

Issues and pull requests are welcome:
[github.com/RMDxRambod/RMD-Panel/issues](https://github.com/RMDxRambod/RMD-Panel/issues)

- Keep FA/EN strings in sync and test RTL/LTR at 320/360/390/430px.
- Never commit secrets, real domains, tokens or chat IDs — use `example.com` placeholders.
- Run the panel tests (`python3 -m unittest discover -s panel-host/tests`) and installer tests before opening a PR.
- See [CONTRIBUTING.md](CONTRIBUTING.md), and the docs folder for architecture notes:
  [docs/ARCHITECTURE-FA.md](docs/ARCHITECTURE-FA.md) ·
  [docs/RMD-NODE-INSTALLER-FA.md](docs/RMD-NODE-INSTALLER-FA.md) ·
  [panel-host/README.fa.md](panel-host/README.fa.md)

---

## ❤️ Support the project

RMD PANEL is free and open source. If it helps you, you can support
development voluntarily with **USDT on the TRON (TRC20) network**:

```text
TSbcBbpcTiHtXUKNifQZf3e6Mua5dT2Tvm
```

> ⚠️ Send **only USDT on TRC20** to this address. Sending from another
> network (ERC20, BEP20, etc.) may permanently lose the funds.

---

## 📜 License

[AGPL-3.0](LICENSE). If you run a modified version as a network service,
the AGPL requires offering its source to your users. Third-party assets
keep their own licenses (e.g. Vazirmatn — see
`panel-host/assets/LICENSE-Vazirmatn.txt`).

<p align="center">
  <sub>Built for operators who want one panel, honest limits, and a shop that runs itself. 🎮</sub>
</p>


## Developer API

Connect your own bot or website to either panel: scoped API keys, signed webhooks, full docs and runnable Python/Node/PHP examples.

- [English API guide](docs/API-EN.md)
- [مستندات API فارسی](docs/API-FA.md)
- [Examples](integrations/examples/)
- In-panel docs: `/<admin-path>/api/v2/docs?lang=en` (Swagger: `/<admin-path>/api/v1/docs`), OpenAPI at `/<admin-path>/api/v2/openapi.json`
