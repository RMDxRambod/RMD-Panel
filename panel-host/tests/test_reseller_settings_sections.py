# -*- coding: utf-8 -*-
"""Reseller settings sections, domain guide/check, admin detail,
and the two subscription-template sections (exclusive vs import)."""

import os
import re
import sqlite3
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_panel_host import Client, login, make_client  # noqa: E402


class ResellerSettingsSectionsTest(unittest.TestCase):
    def setUp(self):
        self.records = {}
        self.client = make_client(
            self,
            central_url="https://panel.shopone.example",
            reseller_domain="reseller.shopone.example",
            dns_record_resolver=lambda name, rtype:
                self.records.get((name, rtype), []),
            tls_checker=lambda domain: True)
        login(self.client)
        resp = self.client.post_form("/admin/resellers/new", {
            "username": "shop1", "password": "Reseller-Pass-1",
            "name": "shop1", "brand_name": "ShopOne",
            "max_users": "10", "traffic_cap_gb": "100",
            "expires_at_input": "", "allowed_plans": ["gaming"],
            "node_mode": "own", "node_ids": []})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        self.reseller = self.db(
            "SELECT * FROM resellers WHERE username='shop1'")[0]
        self.rc = Client(self.client.app)
        _orig = self.rc.request
        self.rc.request = lambda m, p, **kw: _orig(
            m, p, headers={"Host": "reseller.shopone.example"}, **kw)
        self.rc.get("/reseller/login")
        resp = self.rc.post_form("/reseller/login", {
            "username": "shop1", "password": "Reseller-Pass-1"})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        self.rc.cookies["wpd_lang"] = "fa"
        self.client.cookies["wpd_lang"] = "fa"

    def db(self, sql, params=()):
        conn = sqlite3.connect(self.client.db_path)
        conn.row_factory = sqlite3.Row
        try:
            return [dict(r) for r in
                    conn.execute(sql, params).fetchall()]
        finally:
            conn.close()

    def test_settings_tabs_each_section(self):
        expectations = {
            "profile": "پروفایل و برند",
            "theme": "تم صفحه اشتراک",
            "domain": "دامنه اشتراک",
            "bot": "ربات فروش",
            "prices": "قیمت‌ها و پلن‌ها",
            "texts": "متن‌های ربات",
            "security": "امنیت و رمز",
            "stats": "آمار و مصرف",
        }
        for tab, label in expectations.items():
            body = self.rc.get(
                "/reseller/settings?tab=" + tab)["body"]
            self.assertIn(label, body, tab)
            # Faoxima pattern: no top tabs, sidebar accordion instead.
            self.assertNotIn('<div class="tabs">', body, tab)
            self.assertIn('class="side-collapse"', body, tab)
            self.assertIn('/reseller/settings?tab=' + tab, body, tab)
        # Saving one section does not wipe the others.
        resp = self.rc.post_form("/reseller/settings", {
            "section": "texts", "support": "@ShopSupport",
            "welcome": "سلام", "rules": "قانون", "faq": "پاسخ"})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        row = self.db("SELECT * FROM resellers WHERE id=?",
                      (self.reseller["id"],))[0]
        self.assertEqual(row["bot_welcome"], "سلام")
        self.assertEqual(row["brand_name"], "ShopOne")
        resp = self.rc.post_form("/reseller/settings", {
            "section": "profile", "brand_name": "ShopNew",
            "sub_slogan": "", "sub_logo_data": ""})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        row = self.db("SELECT * FROM resellers WHERE id=?",
                      (self.reseller["id"],))[0]
        self.assertEqual(row["brand_name"], "ShopNew")
        self.assertEqual(row["bot_welcome"], "سلام")

    def test_domain_guide_and_connection_check(self):
        resp = self.rc.post_form("/reseller/settings", {
            "section": "domain", "sub_domain": "sub.shopone.example"})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        body = self.rc.get("/reseller/settings?tab=domain")["body"]
        for needle in ("CNAME", "TXT", "TTL", "300",
                       "panel.shopone.example",
                       "_rmd-verify.sub.shopone.example",
                       "خاکستری", "نیم‌سرور", "AutoSSL",
                       "منتظر اتصال", "بررسی اتصال", "data-copy"):
            self.assertIn(needle, body, needle)
        row = self.db("SELECT * FROM resellers WHERE id=?",
                      (self.reseller["id"],))[0]
        token = row["sub_domain_token"]
        self.assertIn(token, body)
        # Wrong records: check fails with a clear hint, stays pending.
        resp = self.rc.post_form(
            "/reseller/settings/check-domain", {})
        self.assertEqual(resp["status"], 302)
        body = self.rc.get("/reseller/settings?tab=domain")["body"]
        self.assertIn("رکورد TXT دیده نمی‌شود", body)
        # Right TXT + CNAME: verified, resolution + HTTPS green.
        self.records[("_rmd-verify.sub.shopone.example", "TXT")] = \
            [token]
        self.records[("sub.shopone.example", "CNAME")] = \
            ["panel.shopone.example"]
        resp = self.rc.post_form(
            "/reseller/settings/check-domain", {})
        self.assertEqual(resp["status"], 302)
        row = self.db("SELECT * FROM resellers WHERE id=?",
                      (self.reseller["id"],))[0]
        self.assertEqual(row["sub_domain_status"], "verified")
        self.assertEqual(row["sub_tls_status"], "active")
        body = self.rc.get("/reseller/settings?tab=domain")["body"]
        self.assertIn("متصل است", body)
        # Duplicate claim by another reseller is refused.
        self.client.post_form("/admin/resellers/new", {
            "username": "shop2", "password": "Reseller-Pass-1",
            "name": "shop2", "brand_name": "ShopTwo",
            "max_users": "10", "traffic_cap_gb": "100",
            "expires_at_input": "", "allowed_plans": ["gaming"],
            "node_mode": "own", "node_ids": []})
        rc2 = Client(self.client.app)
        _orig2 = rc2.request
        rc2.request = lambda m, p, **kw: _orig2(
            m, p, headers={"Host": "reseller.shopone.example"}, **kw)
        rc2.get("/reseller/login")
        rc2.post_form("/reseller/login", {
            "username": "shop2", "password": "Reseller-Pass-1"})
        resp = rc2.post_form("/reseller/settings", {
            "section": "domain",
            "sub_domain": "sub.shopone.example"})
        self.assertEqual(resp["status"], 400)

    def test_admin_detail_sections_lock_reset(self):
        rid = self.reseller["id"]
        body = self.client.get(
            "/admin/resellers/%s/settings" % rid)["body"]
        for label in ("پروفایل و برند", "تم صفحه اشتراک",
                      "دامنه اشتراک", "ربات فروش", "قیمت‌ها و پلن‌ها",
                      "متن‌های ربات", "امنیت و رمز", "آمار و مصرف",
                      "قفل تم و دامنه", "بازنشانی تم و دامنه"):
            self.assertIn(label, body, label)
        resp = self.client.post_form(
            "/admin/resellers/%s/lock" % rid, {})
        self.assertEqual(resp["status"], 302)
        row = self.db("SELECT * FROM resellers WHERE id=?",
                      (rid,))[0]
        self.assertEqual(row["sub_locked"], 1)
        resp = self.rc.post_form("/reseller/settings", {
            "section": "profile", "brand_name": "Hacked",
            "sub_slogan": "", "sub_logo_data": ""})
        self.assertEqual(resp["status"], 400)
        resp = self.client.post_form(
            "/admin/resellers/%s/unlock" % rid, {})
        self.assertEqual(resp["status"], 302)
        row = self.db("SELECT * FROM resellers WHERE id=?",
                      (rid,))[0]
        self.assertEqual(row["sub_locked"], 0)

    def test_template_sections_admin_and_reseller(self):
        for client, base in ((self.client, "/admin/themes"),
                             (self.rc, "/reseller/themes")):
            body = client.get(base + "?tab=builtin")["body"]
            self.assertIn("تمپلیت‌های اختصاصی پنل", body, base)
            self.assertIn("Liquid Glass", body, base)
            self.assertNotIn("وارد کردن تم صفحه اشتراک</h2>",
                             body, base)
            body = client.get(base + "?tab=import")["body"]
            self.assertIn("وارد کردن تم صفحه اشتراک", body, base)
            for needle in ("GitHub", "ZIP", "پیش‌نمایش",
                           "اجرا نمی‌شود", "تمپلیت اختصاصی"):
                self.assertIn(needle, body, base + needle)
            self.assertNotIn("Liquid Glass تیره", body, base)


if __name__ == "__main__":
    unittest.main()
