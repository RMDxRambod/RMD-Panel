# -*- coding: utf-8 -*-
"""Round-6 regressions: billing commit, SSRF, backup cap,
bot-secret race, update journal/zip caps, IP forms, lang
referer, miniapp confirmations, brand leaks, a11y, TOTP,
discount masking, sweep billing, webhook/broadcast bounds,
IP conflict, bot menu/ticket/games/sub-page."""

import os
import sys
import tempfile
import threading
import unittest
import zipfile

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as master  # noqa: E402
import dns_sales  # noqa: E402
import gateways  # noqa: E402
import miniapp  # noqa: E402
from test_dns_sales import DnsSalesTest  # noqa: E402
from test_payg_panel_wallet import PaygTest  # noqa: E402


class Round6BillingTest(unittest.TestCase):
    setUp = PaygTest.setUp

    make_payg = PaygTest.make_payg
    add_user = PaygTest.add_user
    wallet = PaygTest.wallet
    def test_two_heartbeats_commit_billing_once(self):
        rid = self.make_payg(balance_toman=100000)
        self.add_user(rid, "hb1")
        self.clock[0] += 3600
        conn = self.conn()
        gw = conn.execute(
            "SELECT * FROM gateways WHERE id='gw1'").fetchone()
        before = self.wallet(rid)["balance_micro"]
        master.gateway_config(conn, gw, now=self.clock[0],
                              app=self.panel_app)
        self.assertFalse(conn.in_transaction)
        after_first = self.wallet(rid)["balance_micro"]
        self.assertLess(after_first, before)
        # Second heartbeat at the same instant charges nothing
        # more and still leaves no open write transaction.
        master.gateway_config(conn, gw, now=self.clock[0],
                              app=self.panel_app)
        self.assertFalse(conn.in_transaction)
        self.assertEqual(self.wallet(rid)["balance_micro"],
                         after_first)
        conn.close()

    def test_usage_ledger_aggregates_per_day(self):
        rid = self.make_payg(balance_toman=100000)
        self.add_user(rid, "agg1")
        conn = self.conn()
        for step in (600, 600, 600):
            self.clock[0] += step
            master.bill_reseller_wallet(
                conn, rid, now=self.clock[0])
            conn.commit()
        rows = self.db(
            "SELECT * FROM reseller_wallet_tx WHERE "
            "reseller_id=? AND kind='usage'", (rid,))
        self.assertEqual(len(rows), 1)
        conn.close()


class Round6UnitTest(unittest.TestCase):
    def test_aban_residesh_base_url_ssrf_rejected(self):
        for name in ("abangateway", "residesh"):
            cfg = {"enabled": True, "api_key": "k",
                   "base_url": "https://127.0.0.1",
                   "_resolver": lambda host: ["127.0.0.1"]}
            self.assertNotIn(name, gateways.enabled_gateways(
                {name: cfg}))
            self.assertFalse(gateways.base_url_syntax_ok(
                "abangateway", "http://example.com"))
            self.assertFalse(gateways.base_url_syntax_ok(
                "residesh", "https://example.com:8443"))
            self.assertTrue(gateways.base_url_syntax_ok(
                "abangateway", "https://example.com"))

    def test_fixed_gateway_no_redirect_and_cap(self):
        import inspect
        src = inspect.getsource(gateways.default_http)
        self.assertIn("_NoRedirect", src)
        self.assertIn("max_response_bytes", src)

    def test_restore_cap_above_100k(self):
        self.assertGreater(master.MAX_RESTORE_ROWS, 100000)

    def test_bot_secret_concurrent_and_partial(self):
        class FakeApp:
            def __init__(self, path):
                self.cfg = {"bot_secret_key": "",
                            "bot_secret_key_file": path,
                            "db_path": path + ".db"}
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "bot-secret.key")
            results = []
            threads = [threading.Thread(
                target=lambda: results.append(
                    master._secret_material(
                        FakeApp(path), create=True)))
                for _ in range(8)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            self.assertEqual(len(set(results)), 1)
            self.assertEqual(len(results[0]), 32)
            # Round 19: an existing short/corrupt key file is
            # never overwritten (it may be a truncated copy of
            # the only key); it is a loud SecretError and the
            # bytes on disk stay exactly as they were.
            with open(path, "wb") as fh:
                fh.write(b"short")
            with self.assertRaises(master.SecretError):
                master._secret_material(
                    FakeApp(path), create=True)
            with open(path, "rb") as fh:
                self.assertEqual(fh.read(), b"short")

    def test_extract_zip_cap_before_extract(self):
        with tempfile.TemporaryDirectory() as tmp:
            zpath = os.path.join(tmp, "u.zip")
            with zipfile.ZipFile(zpath, "w") as zf:
                zf.writestr("big.bin", b"x" * 100000)
            dest = os.path.join(tmp, "out")
            os.makedirs(dest)
            with self.assertRaises(Exception):
                master._extract_update_zip(
                    zpath, dest, max_bytes=1000)
            self.assertEqual(os.listdir(dest), [])

    def test_check_password_iteration_cap(self):
        stored = "pbkdf2_sha256$99999999$c2FsdA==$aGFzaA=="
        self.assertFalse(master.check_password("x", stored))

    def test_lang_referer_sub_and_status(self):
        self.assertTrue(master._lang_referer_ok(
            "/sub/abc", on_reseller_host=True))
        self.assertTrue(master._lang_referer_ok(
            "/status", on_reseller_host=True))
        self.assertFalse(master._lang_referer_ok(
            "/reseller/login", on_reseller_host=False))
        self.assertFalse(master._lang_referer_ok(
            "https://evil.example/sub/x", on_reseller_host=True))

    def test_miniapp_ui_contracts(self):
        page = miniapp.page_html("main")
        self.assertNotIn("نامشخص", page)
        self.assertIn("سرورها: آفلاین", page)
        self.assertIn('role="dialog"', page)
        self.assertIn('aria-live="polite"', page)
        self.assertIn("confirm_amount", page)
        self.assertIn('type="password"', page)
        self.assertNotIn("<button", page.split(
            "مشاهده کانال اعتماد")[0].rsplit("<a ", 1)[-1])

    def test_discount_masked_for_viewer(self):
        import inspect
        src = inspect.getsource(dns_sales._discounts_html)
        self.assertIn("mask_codes", src)
        self.assertIn("••••••", src)

    def test_a11y_contracts(self):
        self.assertIn("aria-labelledby", master.modal(
            "m1", "Title", "body"))
        self.assertIn("اقدام‌های row1",
                      master.dots_menu(["x"], "row1"))
        self.assertIn("live-refresh-toggle",
                      master.live_refresh_html())
        self.assertIn("--faint:#84968c", master.CSS)
        self.assertIn("openModal", master.PAGE_JS)
        self.assertIn("aria-expanded", master.PAGE_JS)

    def test_register_ip_form_no_delete_section(self):
        class Req:
            lang = "fa"
            ip = "203.0.113.9"
        user = {"registered_ip": "198.51.100.2",
                "max_clients": 2}
        html = master.register_ip_form_html(
            Req(), "tok", "203.0.113.9", user=user)
        # No buyer delete section at all; one register form.
        self.assertNotIn('name="confirm_delete"', html)
        self.assertNotIn('value="delete:', html)
        self.assertEqual(html.count("<form"), 1)
        self.assertIn('for="reg-password"', html)
        self.assertIn("font-size:16px", html)
        self.assertIn('value="register"', html)


class Round6BotTest(unittest.TestCase):
    setUp = DnsSalesTest.setUp
    seed_node = DnsSalesTest.seed_node
    enable_main_sales = DnsSalesTest.enable_main_sales
    conn = DnsSalesTest.conn

    def test_menu_never_empty_when_all_hidden(self):
        self.enable_main_sales()
        conn = self.conn()
        settings = dns_sales.main_settings(self.panel_app, conn)
        settings["config"] = dict(settings.get("config") or {})
        settings["config"]["menu_layout"] = {
            "hidden": list(dns_sales.MENU_ITEMS),
            "order": list(dns_sales.MENU_ITEMS), "columns": 2}
        bot = dns_sales.DnsSalesBot(self.panel_app, dns_sales.MAIN)
        markup = bot.menu_markup(conn, settings, "fa", 123)
        rows = markup.get("inline_keyboard") or []
        self.assertTrue(rows)
        conn.close()


del PaygTest, DnsSalesTest

if __name__ == "__main__":
    unittest.main()
