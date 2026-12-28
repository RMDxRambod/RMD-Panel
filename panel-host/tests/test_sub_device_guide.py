# -*- coding: utf-8 -*-
"""Per-device setup accordion on every host subscription template.

Templates without a separate guide page (all builtin families except
the tabbed dashboard, plus imported/custom themes) carry the device
accordion inside the subscription page; the tabbed template carries
it inside its own Guide tab. The text is RMD's own: this
subscription's primary/secondary DNS, IP registration on the same
internet, no third-party brand/app/link and no promised feature the
service does not have (mobile-data DNS, Private DNS hostname).
"""
import os
import sqlite3
import sys
import unittest

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as panel  # noqa: E402
from test_panel_host import login, make_client  # noqa: E402

DEVICES = ("ps5", "ps4", "xbox", "switch", "android-data",
           "dns-changer", "android", "iphone",
           "windows", "macos", "router", "tv")
PRIMARY = "203.0.113.7"
# Single node: secondary repeats the node IP.
SECONDARY = PRIMARY


class SubDeviceGuideTest(unittest.TestCase):
    def setUp(self):
        self.client = make_client(self)
        login(self.client)
        now = 1_800_000_000
        conn = sqlite3.connect(self.client.db_path)
        conn.execute(
            "INSERT INTO gateways(id,name,server_ip,enabled,"
            "approval_status,created_at,updated_at) "
            "VALUES('gw1','سرور یک',?,1,'approved',?,?)",
            (PRIMARY, now, now))
        conn.execute(
            "INSERT INTO nodes(id,gateway_id,tenant_id,name,"
            "created_at,updated_at) "
            "VALUES('node1','gw1','tenant1','نود یک',?,?)",
            (now, now))
        conn.execute(
            "INSERT INTO node_users(id,node_id,username,plan,"
            "sub_token_hash,reg_password_hash,created_at,updated_at) "
            "VALUES('u1','node1','buyer1','gaming',?,?,?,?)",
            (panel.node_secret_hash("sub-token-1"),
             panel.node_secret_hash("reg-pass"), now, now))
        conn.commit()
        conn.close()

    def assert_accordion(self, body, key):
        self.assertEqual(body.count('class="device-guides"'), 1, key)
        for device in DEVICES:
            self.assertEqual(
                body.count('data-device="%s"' % device), 1,
                (key, device))
        self.assertIn(PRIMARY, body, key)
        self.assertIn(SECONDARY, body, key)
        # No third-party brand/app/link or invented feature.
        for bad in ("http://", "https://", "App Store",
                    "Google Play", "دانلود اپ", "نصب برنامهٔ",
                    "کانفیگ", "QR"):
            self.assertNotIn(bad, body, (key, bad))

    def test_every_builtin_theme_fa_and_en(self):
        for lang, heading in (("fa", "آموزش تنظیم هر دستگاه"),
                              ("en", "Setup by device")):
            self.client.get("/lang/" + lang)
            for key, _fa, _en, _style in panel.BUILTIN_THEMES:
                body = self.client.get(
                    "/admin/themes/builtin/%s/preview" % key)["body"]
                self.assertIn(heading, body, (lang, key))
                self.assert_accordion(body, (lang, key))

    def test_tabbed_theme_accordion_inside_guide_tab_only(self):
        self.client.get("/lang/fa")
        body = self.client.get(
            "/admin/themes/builtin/dashboard-tabs/preview")["body"]
        status_panel = body.split('class="tab-panel p-status"')[1] \
            .split('class="tab-panel p-dns"')[0]
        dns_panel = body.split('class="tab-panel p-dns"')[1] \
            .split('class="tab-panel p-guide"')[0]
        guide_panel = body.split('class="tab-panel p-guide"')[1]
        self.assertNotIn("device-guides", status_panel)
        self.assertNotIn("device-guides", dns_panel)
        self.assertIn("device-guides", guide_panel)

    def test_inline_themes_have_no_separate_guide_tab(self):
        self.client.get("/lang/fa")
        for key, _fa, _en, style in panel.BUILTIN_THEMES:
            if style["family"] == "tabs":
                continue
            body = self.client.get(
                "/admin/themes/builtin/%s/preview" % key)["body"]
            self.assertNotIn('id="tab-guide"', body, key)
            self.assertIn('id="guide"', body, key)
            self.assertIn("device-guides", body, key)

    def test_imported_theme_gets_accordion_in_subscription_page(self):
        self.client.get("/lang/fa")
        conn = sqlite3.connect(self.client.db_path)
        conn.execute(
            "INSERT INTO sub_themes(id,owner_type,reseller_id,name,"
            "html,created_at) VALUES('theme-x','admin','','Mine',"
            "'<html><body><h1>{{username}}</h1></body></html>',?)",
            (1_800_000_000,))
        panel.set_setting(conn, "active_sub_theme_id", "theme-x")
        conn.commit()
        conn.close()
        body = self.client.get("/sub/sub-token-1")["body"]
        self.assertIn("buyer1", body)
        self.assertIn("ثبت IP من", body)
        self.assertIn("آموزش تنظیم هر دستگاه", body)
        self.assert_accordion(body, "imported")

    def test_guide_text_matches_real_service(self):
        fa = panel._sub_guide_html(False, PRIMARY, SECONDARY)
        en = panel._sub_guide_html(True, PRIMARY, SECONDARY)
        # Register from the same internet; cap delete/replace.
        self.assertIn("همان اینترنتی که دستگاهت به آن وصل است", fa)
        self.assertIn("سقف IP پر بود", fa)
        self.assertIn("same internet your device", en)
        # Honest limits instead of wrong steps.
        self.assertIn("Private DNS", fa)
        self.assertIn("اینترنت موبایل", fa)
        self.assertIn("does not", en)
        self.assertIn("mobile data", en)
        self.assertIn("این VPN نیست", fa)
        # Mobile-data alternative is explicit now: DNS Changer
        # with a single DNS, second field always empty.
        self.assertIn("DNS Changer", fa)
        self.assertIn("خانهٔ دوم را همیشه خالی", fa)
        self.assertNotIn("لازم نیست نصبشان", fa)
        self.assertNotIn("do not need to install", en)
        # Both DNS values, primary first (single node repeats
        # the same IP as secondary).
        self.assertGreaterEqual(fa.count(PRIMARY), 2)
        self.assertLess(en.index("Primary"), en.index("Secondary"))


if __name__ == "__main__":
    unittest.main()
