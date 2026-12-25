#!/usr/bin/env python3
"""Minimal separate Telegram bot selling RMD PANEL subscriptions via the API.

Setup:
    pip install requests
    export RMD_PANEL_URL="https://panel.example.com/ADMIN_PATH"  # server panel: include hidden admin path; host panel: domain root only
    export RMD_API_KEY="rmd_..."          # create in panel: API & Developer
    export TELEGRAM_BOT_TOKEN="..."       # from @BotFather
    python3 python_telegram_bot.py

The bot long-polls Telegram; /buy creates a 30-day client on the panel and
delivers the subscription link. Add your own payment step before /buy in
production. No secrets live in this file.
"""
import os
import time
import uuid

import requests

PANEL = os.environ["RMD_PANEL_URL"].rstrip("/") + "/api/v1"
HEADERS = {"Authorization": "Bearer " + os.environ["RMD_API_KEY"], "X-RMD-Envelope": "1"}
TG = "https://api.telegram.org/bot" + os.environ["TELEGRAM_BOT_TOKEN"]


def api(method, path, **kw):
    r = requests.request(method, PANEL + path, headers=HEADERS, timeout=20, **kw)
    body = r.json()
    if not body.get("ok", r.ok):
        raise RuntimeError(body.get("error", body))
    return body.get("data", body)


def send(chat_id, text):
    requests.post(TG + "/sendMessage", json={"chat_id": chat_id, "text": text}, timeout=20)


def buy(chat_id, user_id):
    username = f"tg{user_id}_{uuid.uuid4().hex[:6]}"
    data = api("POST", "/clients", json={"username": username, "days": 30, "client_limit": 2})
    send(chat_id,
         "✅ اشتراک شما ساخته شد\n"
         f"لینک اشتراک: {data.get('subscription_url','')}\n"
         f"DNS اصلی: {data.get('dns_primary','')}\n"
         f"DNS فرعی: {data.get('dns_secondary','')}\n"
         f"رمز ثبت IP: {data.get('ip_password','')}")


def main():
    offset = 0
    while True:
        try:
            updates = requests.get(TG + "/getUpdates",
                                   params={"offset": offset, "timeout": 30},
                                   timeout=40).json().get("result", [])
            for u in updates:
                offset = u["update_id"] + 1
                msg = u.get("message") or {}
                text = (msg.get("text") or "").strip()
                chat_id = (msg.get("chat") or {}).get("id")
                if not chat_id:
                    continue
                if text == "/start":
                    send(chat_id, "سلام! برای خرید اشتراک DNS گیمینگ /buy را بزنید.")
                elif text == "/buy":
                    buy(chat_id, msg["from"]["id"])
                elif text == "/status":
                    st = api("GET", "/status")
                    send(chat_id, f"پنل آنلاین است — نسخه {st.get('version','')}")
        except Exception as exc:  # keep polling; log for the operator
            print("error:", exc)
            time.sleep(3)


if __name__ == "__main__":
    main()
