# -*- coding: utf-8 -*-
"""Dedupe menus, no wholesale/renewal-cashback, three-mode bulk
charge, full single-user management."""

import os
import shutil
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as master  # noqa: E402
import dns_sales  # noqa: E402
from test_dns_sales import DnsSalesTest, cb, msg  # noqa: E402
from test_panel_ux_fixes import PanelUxTest  # noqa: E402


class DedupeBulkUserTest(PanelUxTest):
    def seed_people(self):
        bot = self.main_bot()
        self.seed_wallet(bot, 111, 1000)
        self.seed_wallet(bot, 222, 2000)
        conn = self.conn()
        conn.execute(
            "INSERT INTO resellers(id,username,password_hash,"
            "enabled,telegram_user_id,created_at,updated_at) "
            "VALUES('r1','paneluser','x',1,'222',?,?)",
            (self.clock[0], self.clock[0]))
        conn.execute(
            "INSERT INTO node_users(id,node_id,username,plan,"
            "telegram_user_id,reseller_id,enabled,expires_at,"
            "created_at,updated_at) VALUES('u1','node1','dns1',"
            "'gaming','111','',1,?,?,?)",
            (self.clock[0] + 86400, self.clock[0], self.clock[0]))
        conn.commit()
        conn.close()
        return bot

    def panel_balance(self):
        conn = self.conn()
        row = conn.execute(
            "SELECT balance_micro FROM reseller_wallets "
            "WHERE reseller_id='r1'").fetchone()
        conn.close()
        return int(row["balance_micro"]) if row else 0

    def bot_balance(self, uid):
        conn = self.conn()
        value = dns_sales.wallet_balance(conn, "main", uid)
        conn.close()
        return value

    def test_bulk_three_modes(self):
        self.seed_people()
        conn = self.conn()
        # Panel only: only 222 (panel owner), panel wallet.
        report = dns_sales.bulk_charge_wallets(
            conn, "main", 20000, mode="panel",
            now=self.clock[0], batch_id="b-panel")
        conn.commit()
        self.assertEqual(
            (report["panel_count"], report["bot_count"]), (1, 0))
        self.assertEqual(self.panel_balance(),
                         20000 * master.MICRO)
        self.assertEqual(self.bot_balance(222), 2000)
        self.assertEqual(self.bot_balance(111), 1000)
        # Bot all.
        report = dns_sales.bulk_charge_wallets(
            conn, "main", 5000, mode="bot",
            now=self.clock[0], batch_id="b-bot")
        conn.commit()
        self.assertEqual(
            (report["panel_count"], report["bot_count"]), (0, 2))
        self.assertEqual(self.bot_balance(111), 6000)
        self.assertEqual(self.bot_balance(222), 7000)
        # Smart: 222 -> panel only, 111 -> bot only.
        report = dns_sales.bulk_charge_wallets(
            conn, "main", 20000, mode="smart",
            now=self.clock[0], batch_id="b-smart")
        conn.commit()
        self.assertEqual(
            (report["panel_count"], report["bot_count"]), (1, 1))
        self.assertEqual(self.panel_balance(),
                         40000 * master.MICRO)
        self.assertEqual(self.bot_balance(222), 7000)
        self.assertEqual(self.bot_balance(111), 26000)
        # Replay same batch: idempotent.
        report = dns_sales.bulk_charge_wallets(
            conn, "main", 20000, mode="smart",
            now=self.clock[0], batch_id="b-smart")
        conn.commit()
        conn.close()
        self.assertEqual(report["total_count"], 0)
        self.assertEqual(self.bot_balance(111), 26000)

    def test_bulk_bot_flow_and_users_no_receipt_queue(self):
        bot = self.seed_people()
        bot.process_update(cb(999, "ds:adm:sec:users",
                              username="admin"))
        labels = self.buttons()
        self.assertFalse(any("صف رسید" in b for b in labels))
        bot.process_update(cb(999, "ds:adm:bulkmenu",
                              username="admin"))
        labels = self.buttons()
        for needle in ("فقط کیف پول پنل", "هوشمند",
                       "کیف پول ربات همه"):
            self.assertTrue(any(needle in b for b in labels),
                            needle)
        bot.process_update(cb(999, "ds:adm:bulkcharge:smart",
                              username="admin"))
        bot.process_update(msg(999, "20000", username="admin"))
        self.assertTrue(any("هوشمند" in t
                            for t in self.sent_texts()))
        bot.process_update(cb(999, "ds:adm:bulkchargeok",
                              username="admin"))
        self.assertEqual(self.panel_balance(),
                         20000 * master.MICRO)
        self.assertEqual(self.bot_balance(222), 2000)
        self.assertEqual(self.bot_balance(111), 21000)
        self.assertTrue(any("شارژ همگانی انجام شد" in t
                            for t in self.sent_texts()))

    def test_menus_deduped(self):
        bot = self.main_bot()
        bot.process_update(cb(999, "ds:adm", username="admin"))
        labels = self.buttons()
        self.assertFalse(any("مالی و گزارشات" in b
                             for b in labels))
        self.assertFalse(any("آمار ربات" in b for b in labels))
        self.assertTrue(any("فروشگاه و مالی" in b
                            for b in labels))
        self.assertTrue(any("مدیریت پنل‌ها و سرورها" in b
                            for b in labels))
        # Shop hub: no panel duplicate, no wholesale/renewal.
        bot.process_update(cb(999, "ds:adm:sec:shop",
                              username="admin"))
        labels = self.buttons()
        for gone in ("پنل نمایندگی", "عمده", "کش‌بک تمدید",
                     "کد دعوت"):
            self.assertFalse(any(gone in b for b in labels), gone)
        self.assertTrue(any("آمار و گزارش" in b for b in labels))
        # Old finance button lands in shop.
        bot.process_update(cb(999, "ds:adm:sec:finance",
                              username="admin"))
        self.assertTrue(any("فروشگاه و مالی" in t
                            for t in self.sent_texts()))
        # Panels hub is the one panel place.
        bot.process_update(cb(999, "ds:adm:sec:panels",
                              username="admin"))
        labels = self.buttons()
        self.assertTrue(any("قیمت و تنظیمات پنل" in b
                            for b in labels))
        self.assertFalse(any("کد دعوت" in b for b in labels))
        # Web: no wholesale/renewal/invite anywhere in sales.
        for tab in ("plans", "panel", "users", "stats", "tools"):
            body = self.client.get(
                "/admin/sales?tab=" + tab)["body"]
            for gone in ("خرید عمده", "کش‌بک تمدید", "کد دعوت",
                         "صف رسید"):
                self.assertNotIn(gone, body, tab)
        body = self.client.get("/admin/sales?tab=users")["body"]
        for needle in ("هوشمند", "فقط کیف پول پنل",
                       "کیف پول ربات همه"):
            self.assertIn(needle, body)

    def test_single_user_management(self):
        bot = self.seed_people()
        bot.process_update(cb(999, "ds:adm:user:222:view",
                              username="admin"))
        labels = self.buttons()
        for needle in ("پیام مستقیم به کاربر", "اشتراک‌ها",
                       "سفارش‌ها", "تراکنش‌ها",
                       "شارژ/کسر کیف پول ربات",
                       "شارژ/کسر کیف پول پنل", "وضعیت پنل",
                       "غیرفعال موقت پنل", "بن خریدار"):
            self.assertTrue(any(needle in b for b in labels),
                            needle)
        self.assertFalse(any("پاسخ پشتیبانی" in b
                             for b in labels))
        # Panel wallet charge + debit via user page.
        bot.process_update(cb(999, "ds:adm:user:222:panelwallet",
                              username="admin"))
        bot.process_update(msg(999, "30000", username="admin"))
        self.assertEqual(self.panel_balance(),
                         30000 * master.MICRO)
        bot.process_update(cb(999, "ds:adm:user:222:panelwallet",
                              username="admin"))
        bot.process_update(msg(999, "-10000", username="admin"))
        self.assertEqual(self.panel_balance(),
                         20000 * master.MICRO)
        # Temporary panel disable from user page.
        bot.process_update(cb(999, "ds:adm:user:222:paneltoggle",
                              username="admin"))
        rows = self.db("SELECT enabled FROM resellers "
                       "WHERE id='r1'")
        self.assertEqual(rows[0]["enabled"], 0)
        # Subscription extend + toggle for 111.
        bot.process_update(cb(999, "ds:adm:user:111:view",
                              username="admin"))
        labels = self.buttons()
        self.assertTrue(any("تمدید اشتراک" in b for b in labels))
        before = self.db("SELECT expires_at FROM node_users "
                         "WHERE id='u1'")[0]["expires_at"]
        bot.process_update(cb(999, "ds:adm:user:111:extend",
                              username="admin"))
        bot.process_update(msg(999, "10", username="admin"))
        after = self.db("SELECT expires_at FROM node_users "
                        "WHERE id='u1'")[0]["expires_at"]
        self.assertEqual(after - before, 10 * 86400)
        bot.process_update(cb(999, "ds:adm:user:111:subtoggle",
                              username="admin"))
        self.assertEqual(self.db(
            "SELECT enabled FROM node_users WHERE id='u1'"
        )[0]["enabled"], 0)
        # Sub views render and back goes to the user.
        bot.process_update(cb(999, "ds:adm:user:111:subs",
                              username="admin"))
        self.assertIn("ds:adm:user:111:view", self.callbacks())



    def test_main_menu_short_subbuttons_in_place(self):
        bot = self.seed_people()
        self.add_offer("main")
        conn = self.conn()
        master.set_setting(conn, "dns_sales_trial_days", "1")
        conn.commit(); conn.close()
        self.transport.calls.clear()
        bot.process_update(msg(111, "/start"))
        labels = self.buttons()
        # Exact two-section DNS rows + Mini App (+ admin row
        # only for admins; this buyer is not one).
        for label in ("⚡ خرید اشتراک DNS", "اشتراک‌های من",
                      "کیف پول", "پشتیبانی", "سرویس تست",
                      "بخش خرید پنل", "آموزش استفاده",
                      "سوالات متداول", "زیرمجموعه‌گیری"):
            self.assertIn(label, labels)
        for gone in ("تمدید", "تعرفه", "سفارش", "قوانین"):
            self.assertFalse(any(gone in b for b in labels), gone)
        # Renewal inside my subs (per sub) + orders there.
        bot.process_update(cb(111, "ds:mysubs"))
        bot.process_update(cb(111, "ds:mysubslist"))
        labels = self.buttons()
        self.assertTrue(any("تمدید" in b for b in labels))
        self.assertTrue(any("سفارش" in b for b in labels))
        # Trial under buy; the tariff button is gone entirely.
        bot.process_update(cb(111, "ds:buy"))
        labels = self.buttons()
        self.assertTrue(any("تست رایگان" in b for b in labels))
        self.assertFalse(any("تعرفه" in b for b in labels))
        # Referral + orders under wallet.
        bot.process_update(cb(111, "ds:wallet"))
        labels = self.buttons()
        self.assertTrue(any("زیرمجموعه" in b for b in labels))
        self.assertTrue(any("سفارش" in b for b in labels))
        # Faq/rules under education; no tariff button there.
        bot.process_update(cb(111, "ds:education"))
        labels = self.buttons()
        self.assertFalse(any("تعرفه" in b for b in labels))
        for needle in ("سوالات متداول", "قوانین"):
            self.assertTrue(any(needle in b for b in labels),
                            needle)
        # Old bare renew button lands in my subs.
        bot.process_update(cb(111, "ds:renew"))
        self.assertTrue(any("تمدید" in b
                            for b in self.buttons()))

    def test_reaction_picker_bot_and_web(self):
        bot = self.main_bot()
        bot.process_update(cb(999, "ds:adm:react",
                              username="admin"))
        labels = self.buttons()
        for needle in ("شروع ربات", "پیام خرید", "پیام اشتراک",
                       "پیام کیف پول", "پیام پشتیبانی",
                       "هر پیام دیگر"):
            self.assertTrue(any(needle in b for b in labels),
                            needle)
        self.assertTrue(any("ری‌اکشن" in t
                            for t in self.sent_texts()))
        bot.process_update(cb(999, "ds:adm:react:start",
                              username="admin"))
        labels = self.buttons()
        self.assertTrue(any("🔥" in b for b in labels))
        self.assertTrue(any("خاموش" in b for b in labels))
        idx = dns_sales.REACTION_EMOJIS.index("🔥")
        bot.process_update(cb(
            999, "ds:adm:reactset:start:%d" % idx,
            username="admin"))
        cfg = dns_sales.bot_config(self.conn(), "main")
        self.assertEqual(
            cfg["antispam"]["reactions"]["start"], "🔥")
        # Trigger mapping is real.
        self.assertEqual(
            dns_sales.reaction_section_for("/start"), "start")
        self.assertEqual(
            dns_sales.reaction_section_for("خرید می‌خوام"), "buy")
        self.assertEqual(
            dns_sales.reaction_section_for("سلام"), "message")
        # Legacy free-text values are dropped safely.
        conn = self.conn()
        dns_sales.update_bot_config(
            conn, "main",
            {"antispam": {"reactions": {"buy": "🎮",
                                        "nope": "🔥"}}},
            now=self.clock[0])
        conn.commit(); conn.close()
        cfg = dns_sales.bot_config(self.conn(), "main")
        self.assertEqual(cfg["antispam"]["reactions"], {})
        # Web: section label one side, emoji select other side.
        body = self.client.get(
            "/admin/sales?tab=features")["body"]
        for needle in ("ری‌اکشن‌ها", "شروع ربات",
                       'name="reaction_start"',
                       'name="reaction_message"', "🚫 خاموش"):
            self.assertIn(needle, body)
        self.assertNotIn("ری‌اکشن بخشی", body)

    def test_miniapp_nav_aligned(self):
        import miniapp
        html = miniapp.PAGE_HTML if hasattr(
            miniapp, "PAGE_HTML") else ""
        if not html:
            import inspect
            html = inspect.getsource(miniapp)
        self.assertIn("📚 آموزش", html)
        self.assertNotIn("••• بیشتر", html)
        # Renewal only inside subs view.
        subs = html[html.index("function vSubs"):]
        subs = subs[:subs.index("function vWallet")]
        self.assertIn('t("renew")', subs)
        self.assertIn('renew:"🔁 تمدید"', html)
        self.assertIn('renew:"🔁 Renew"', html)
        wallet = html[html.index("function vWallet"):]
        wallet = wallet[:wallet.index("function vPanel")]
        self.assertIn('t("referral")', wallet)
        self.assertIn('referral:"👥 زیرمجموعه‌گیری"', html)
        self.assertIn('t("myOrders")', wallet)
        self.assertIn('myOrders:"🧾 سفارش‌های من"', html)


    def test_master_panel_update(self):
        import hashlib, io, json, os, tempfile, zipfile
        # Build a fake official release.
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("panel-host/app.py", "# new app\nPANEL_VERSION = '9.9.9'\ndef migrate_db(conn):\n    conn.execute('CREATE TABLE IF NOT EXISTS _mig_ok(x)')\n")
            zf.writestr("panel-host/dns_sales.py", "# new\n")
            zf.writestr("panel-host/miniapp.py", "# new\n")
            zf.writestr("panel-host/gateways.py", "# new\n")
            zf.writestr("panel-host/../evil.py", "evil")
        payload = buf.getvalue()
        sha = hashlib.sha256(payload).hexdigest()
        release = {"tag_name": "v1.0.0",
                   "html_url": "https://github.com/x/y/releases",
                   "published_at": "2026-12-23",
                   "assets": [
                       {"name": "panel-version.json",
                        "browser_download_url":
                        "https://github.com/RMDxRambod/RMD-Panel/releases/download/v9.9.9/panel-version.json"},
                       {"name": "RMD-PANEL-Host-cPanel.zip",
                        "browser_download_url":
                        "https://github.com/RMDxRambod/RMD-Panel/releases/download/v9.9.9/RMD-PANEL-Host-cPanel.zip"},
                       {"name": "SHA256SUMS.txt",
                        "browser_download_url":
                        "https://github.com/RMDxRambod/RMD-Panel/releases/download/v9.9.9/SHA256SUMS.txt"}]}
        class Resp:
            def __init__(self, data):
                self.data = data
                self.pos = 0
            def read(self, n=-1):
                if n is None or n < 0:
                    chunk = self.data[self.pos:]
                    self.pos = len(self.data)
                    return chunk
                chunk = self.data[self.pos:self.pos + n]
                self.pos += len(chunk)
                return chunk
            def __enter__(self): return self
            def __exit__(self, *a): return False
        def opener(url):
            if "releases/latest" in url:
                return Resp(json.dumps(release).encode())
            if url.endswith("panel-version.json"):
                return Resp(json.dumps(
                    {"version": "9.9.9"}).encode())
            if url.endswith("SHA256SUMS.txt"):
                return Resp(("%s  RMD-PANEL-Host-cPanel.zip\n"
                             % sha).encode())
            return Resp(payload)
        found = master.fetch_panel_update(opener)
        self.assertTrue(found["available"])
        self.assertEqual(found["version"], "9.9.9")
        self.assertEqual(found["sha256"], sha)
        # Apply into a temp install dir; data preserved, backup made.
        install = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, install, ignore_errors=True)
        with open(os.path.join(install, "app.py"), "w") as fh:
            fh.write("# old\n")
        os.makedirs(os.path.join(install, "panel-data"))
        with open(os.path.join(install, "panel-data",
                               "keep.txt"), "w") as fh:
            fh.write("keep")
        conn = self.conn()
        ok, message = master.apply_panel_update(
            self.panel_app, conn, opener=opener,
            install_dir=install)
        conn.close()
        self.assertTrue(ok, message)
        with open(os.path.join(install, "app.py")) as fh:
            self.assertIn("new app", fh.read())
        with open(os.path.join(install, "panel-data",
                               "keep.txt")) as fh:
            self.assertEqual(fh.read(), "keep")
        self.assertFalse(os.path.exists(
            os.path.join(os.path.dirname(install), "evil.py")))
        data_dir = os.path.dirname(os.path.abspath(
            self.panel_app.cfg["db_path"]))
        backups = [n for n in os.listdir(
            os.path.join(data_dir, "backups"))
            if n.startswith("rmd-panel-backup-")]
        self.assertEqual(len(backups), 1)
        # Bad checksum: nothing changes.
        def bad_opener(url):
            if url.endswith("RMD.zip"):
                return Resp(b"tampered")
            return opener(url)
        conn = self.conn()
        ok, message = master.apply_panel_update(
            self.panel_app, conn, opener=bad_opener,
            install_dir=install)
        conn.close()
        self.assertFalse(ok)
        # Round 7: the first install is pending health proof
        # after restart, so a second apply is blocked before
        # anything (even a tampered zip) can replace it.
        # Round 34: the block message says the restart/health
        # check is automatic -- no manual cPanel restart.
        self.assertIn("اثبات سلامت", message)
        self.assertIn("نیازی به Restart دستی", message)
        # Dashboard banner (master) + update page.
        conn = self.conn()
        master.set_setting(conn, "panel_update_checked_at",
                           self.clock[0])
        master.set_setting(conn, "panel_update_latest",
                           json.dumps(found))
        conn.commit(); conn.close()
        body = self.client.get("/admin/dashboard")["body"]
        self.assertIn("آپدیت تازه پنل مستر", body)
        self.assertIn("/admin/update", body)
        body = self.client.get("/admin/update")["body"]
        for needle in ("نسخه فعلی", "9.9.9", "آپدیت خودکار امن",
                       "panel-data", "rollback", sha):
            self.assertIn(needle, body)
        # Reseller panel never shows it.
        self.make_reseller()
        from test_panel_host import Client
        rc = Client(self.client.app)
        rc.get("/reseller/login")
        resp = rc.post_form("/reseller/login", {
            "username": "res1", "password": "password123"})
        self.assertEqual(resp["status"], 302)
        rc.cookies["wpd_lang"] = "fa"
        for path in ("/reseller", "/reseller/dashboard",
                     "/reseller/sales"):
            body = rc.get(path)["body"]
            self.assertNotIn("/admin/update", body, path)
            self.assertNotIn("آپدیت تازه پنل", body, path)

if __name__ == "__main__":
    unittest.main()

