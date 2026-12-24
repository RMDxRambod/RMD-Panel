# RMD PANEL API examples

Runnable starter code for connecting your own bot or website to RMD PANEL.
Full guide: [docs/API-FA.md](../../docs/API-FA.md) · [docs/API-EN.md](../../docs/API-EN.md)

| File | What it shows |
|---|---|
| `python_telegram_bot.py` | Separate Telegram bot: `/buy` creates a subscription and delivers the link |
| `node_client.mjs` | Node 18+ client: status, create client, idempotent wallet charge |
| `php_website.php` | PHP website: provision after payment + webhook HMAC verification |

All examples read `RMD_PANEL_URL` and `RMD_API_KEY` from the environment.
Create the key in the panel under **API & Developer** with only the scopes you need.
Never commit a real key or ship it to the browser.
