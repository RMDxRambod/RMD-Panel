# -*- coding: utf-8 -*-
"""Round-22 host blockers (audit follow-up):

1. sanitize_theme_html bypasses: unquoted/entity hrefs,
   space/tab/control inside the javascript: scheme, external
   srcset, inline-style external url(), CSS escapes and
   escaped @import -- with a healthy theme left intact.
2. Anti-lock commits must not break atomicity:
   bill_all_reseller_wallets inside a bot-settings backup
   restore stays in the caller's transaction, and
   _broadcast_chunk never commits a caller's pending writes
   (while still holding no lock across sends, so
   database_busy does not come back).
3. Bot chunking counts Telegram UTF-16 visible length and
   never splits an entity/tag; FAQ is delivered whole
   (stored cap 8000), not truncated at 3500.
"""
import html as html_mod
import os
import re
import sqlite3
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as master  # noqa: E402
import dns_sales  # noqa: E402
import test_dns_sales as _ds  # noqa: E402

cb = _ds.cb


class BlockersBase(unittest.TestCase):
    def setUp(self):
        for name in ("seed_node", "conn", "db", "make_reseller",
                     "add_offer", "enable_main_sales",
                     "enable_reseller_bot", "sent_texts"):
            setattr(self, name,
                    getattr(_ds.DnsSalesTest, name).__get__(self))
        _ds.DnsSalesTest.setUp(self)
        self.panel_app.cfg["broadcast_rate_per_sec"] = 0

    def make_payg(self, balance_toman=100000, username="payg1",
                  billed_ago=3600):
        rid = self.make_reseller(username=username)
        conn = self.conn()
        master.ensure_reseller_wallet(
            conn, rid, mode="payg", now=self.clock[0])
        conn.execute(
            "UPDATE reseller_wallets SET billing_mode='payg',"
            "balance_micro=?,last_billed_at=? WHERE reseller_id=?",
            (balance_toman * master.MICRO,
             self.clock[0] - billed_ago, rid))
        conn.commit()
        conn.close()
        return rid

    def wallet_balance(self, rid):
        return self.db(
            "SELECT balance_micro FROM reseller_wallets "
            "WHERE reseller_id=?", (rid,))[0]["balance_micro"]


class SanitizeBypassTest(unittest.TestCase):
    def clean(self, raw):
        return master.sanitize_theme_html(raw)[0]

    def test_dangerous_href_variants_removed(self):
        probes = [
            '<a href=&#106;avascript:alert(1)>x</a>',
            '<a href=java&#115;cript:alert(1)>x</a>',
            '<a href="&#x6a;avascript:alert(1)">x</a>',
            '<a href=" javascript:alert(1)">x</a>',
            '<a href="java\tscript:alert(1)">x</a>',
            '<a href="jav\nascript:alert(1)">x</a>',
            '<a href="jav\rascript:alert(1)">x</a>',
            '<a href="\x01\x02javascript:alert(1)">x</a>',
            '<a href="jav&#x09;ascript:alert(1)">x</a>',
            '<a href="&Tab;javascript&colon;alert(1)">x</a>',
            '<a href="java script:alert(1)">x</a>',
            '<a href="JaVaScRiPt:alert(1)">x</a>',
            '<img src=" data:text/html;base64,PHNjcmlwdD4=">',
        ]
        for raw in probes:
            clean = self.clean(raw)
            self.assertNotIn("javascript", clean.lower(), raw)
            self.assertNotIn("alert(1)", clean, raw)
            self.assertNotIn("data:text/html", clean.lower(), raw)

    def test_external_srcset_dropped_src_kept(self):
        for raw in (
                '<img src="/ok.png" srcset="https://evil.example'
                '/x.png 1x, /ok.png 2x">',
                '<img src="/ok.png" srcset="/ok.png 1x, '
                '&#47;&#47;evil.example/x.png 2x">',
                "<img src='/ok.png' srcset='//evil.example/x.png'>",
                '<source srcset=https://evil.example/x.png>'):
            clean = self.clean(raw)
            self.assertNotIn("evil.example", clean, raw)
            self.assertNotIn("srcset", clean, raw)
        self.assertIn(
            'src="/ok.png"',
            self.clean('<img src="/ok.png" '
                       'srcset="https://evil.example/x.png 1x">'))

    def test_inline_style_external_url(self):
        probes = [
            '<div style="background:url(https://evil.example'
            '/x.png);color:red">x</div>',
            "<div style='background:u\\72l(https://evil.example"
            "/x.png);color:red'>x</div>",
            '<div style=background:url(https://evil.example'
            '/x.png)>x</div>',
            '<div style="background:url(&quot;https://'
            'evil.example/x.png&quot;)">x</div>',
        ]
        for raw in probes:
            clean = self.clean(raw)
            self.assertNotIn("evil.example", clean, raw)
        # The rest of the declaration block survives.
        clean = self.clean(probes[0])
        self.assertIn("color:red", clean)
        self.assertIn("background:none", clean)

    def test_style_block_css_escapes_and_import(self):
        probes = [
            '<style>@\\69mport "https://evil.example/x.css";'
            'a{color:red}</style>',
            '<style>@import "https://evil.example/x.css"</style>',
            '<style>@\\69 mport url(https://evil.example/x.css) '
            'screen;</style>',
            '<style>a{background:u\\72l(https://evil.example'
            '/x.png);color:red}</style>',
            '<style>a{background:url(\\68ttps://evil.example'
            '/x.png)}</style>',
            '<style>a{background:url(https\\3a//evil.example'
            '/x.png)}</style>',
            '<style>a{background-image:image-set('
            '"https://evil.example/x.png" 1x)}</style>',
            '<style>@font-face{src:url(https://evil.example'
            '/f.woff2)}</style>',
        ]
        for raw in probes:
            clean = self.clean(raw)
            self.assertNotIn("evil.example", clean, raw)
        clean = self.clean(probes[0])
        self.assertIn("a{color:red}", clean)
        self.assertNotIn("mport", clean)

    def test_healthy_theme_untouched(self):
        healthy = (
            '<html><head><style>:root{--bg:#000}'
            '@media(max-width:600px){a{color:#fff}}'
            'a{background:url(/img.png)}b{content:"\\201C"}'
            '@font-face{font-family:X;src:url(data:font/woff2;'
            'base64,AAAA) format("woff2")}</style></head><body>'
            '<a href="/sub/{{token}}?a=1&amp;b=2">ok</a>'
            '<a href="#top">t</a><a href="mailto:a@b.c">m</a>'
            '<img src="/img.png" srcset="/img.png 1x, '
            '/img@2x.png 2x">'
            '<img srcset="data:image/png;base64,iVBORw0KGgo= 1x, '
            '/ok@2x.png 2x">'
            '<div style="background:linear-gradient(#000,#111);'
            'color:#fff">x</div>'
            '<div style="background:url(#grad);--x:1">y</div>'
            '</body></html>')
        self.assertEqual(self.clean(healthy), healthy)


class AtomicityTest(BlockersBase):
    def test_bill_all_inside_caller_txn_not_committed(self):
        rid = self.make_payg()
        before = self.wallet_balance(rid)
        conn = self.conn()
        master.set_setting(conn, "atomic_probe", "pending")
        master.bill_all_reseller_wallets(conn, self.clock[0])
        # Billing happened in this transaction...
        in_txn = conn.execute(
            "SELECT balance_micro FROM reseller_wallets "
            "WHERE reseller_id=?", (rid,)).fetchone()[0]
        self.assertLess(in_txn, before)
        # ...but nothing was committed behind the caller:
        # another connection sees neither write, and rollback
        # undoes both.
        self.assertEqual(self.db(
            "SELECT value FROM settings WHERE key='atomic_probe'"),
            [])
        self.assertEqual(self.wallet_balance(rid), before)
        conn.rollback()
        conn.close()
        self.assertEqual(self.wallet_balance(rid), before)

    def test_bill_all_own_txn_commits_per_reseller(self):
        # Periodic path: no caller transaction, so billing is
        # committed (lock released per reseller) without the
        # caller committing anything.
        rid = self.make_payg()
        before = self.wallet_balance(rid)
        conn = self.conn()
        self.assertFalse(conn.in_transaction)
        master.bill_all_reseller_wallets(conn, self.clock[0])
        conn.close()  # no caller commit
        self.assertLess(self.wallet_balance(rid), before)

    def test_restore_rolls_back_wholly_on_later_failure(self):
        rid = self.make_payg()
        before = self.wallet_balance(rid)
        conn = self.conn()
        master.set_setting(conn, "dns_sales_welcome", "ORIGINAL")
        conn.commit()
        payload = {
            "format": "BOT-SETTINGS-1",
            "settings": {"welcome": "RESTORED"},
            "panel_settings": {"payg": {"fixed_hourly": 999}},
            "config": {},
        }
        original = dns_sales.save_bot_config

        def boom(*args, **kwargs):
            raise RuntimeError("later restore step failed")

        dns_sales.save_bot_config = boom
        try:
            with self.assertRaises(RuntimeError):
                dns_sales.import_bot_settings(
                    self.panel_app, conn, "main", payload)
        finally:
            dns_sales.save_bot_config = original
        conn.rollback()
        conn.close()
        # Settings saved before billing, the billing itself and
        # the restored price: all rolled back together.
        self.assertEqual(
            self.db("SELECT value FROM settings WHERE "
                    "key='dns_sales_welcome'")[0]["value"],
            "ORIGINAL")
        self.assertEqual(self.wallet_balance(rid), before)
        self.assertEqual(self.db(
            "SELECT value FROM settings WHERE "
            "key='dns_sales_payg_fixed_hourly'"), [])

    def _seed_broadcast_audience(self):
        self.enable_main_sales()
        conn = self.conn()
        conn.execute(
            "INSERT INTO sales_bot_users(scope,telegram_user_id,"
            "username,lang,first_seen_at,updated_at) VALUES("
            "'main','222','buyer','fa',?,?)",
            (self.clock[0], self.clock[0]))
        conn.commit()
        conn.close()

    def test_broadcast_does_not_commit_caller_pending(self):
        self._seed_broadcast_audience()
        conn = self.conn()
        master.set_setting(conn, "atomic_probe", "pending")
        sent, _cursor, done = dns_sales._broadcast_chunk(
            self.panel_app, conn, "main", "all", "hello",
            transport=self.transport)
        self.assertEqual(sent, 1)
        self.assertTrue(done)
        # The caller's pending write is still uncommitted and
        # rollback still undoes it.
        self.assertEqual(self.db(
            "SELECT value FROM settings WHERE key='atomic_probe'"),
            [])
        conn.rollback()
        conn.close()
        self.assertEqual(self.db(
            "SELECT value FROM settings WHERE key='atomic_probe'"),
            [])

    def test_broadcast_holds_no_lock_and_no_busy_snapshot(self):
        self._seed_broadcast_audience()
        probes = []

        def transport(url, payload, timeout):
            # Another writer must succeed during the send
            # (busy_timeout=0: any held lock fails instantly),
            # and its commit must not stale our snapshot.
            other = sqlite3.connect(self.client.db_path, timeout=0)
            try:
                other.execute("PRAGMA busy_timeout=0")
                other.execute(
                    "INSERT INTO settings(key,value) "
                    "VALUES('concurrent','1') ON CONFLICT(key) "
                    "DO UPDATE SET value='1'")
                other.commit()
                probes.append(True)
            except sqlite3.OperationalError:
                probes.append(False)
            finally:
                other.close()
            return {"ok": True, "result": {"message_id": 42}}

        conn = self.conn()
        sent, _cursor, done = dns_sales._broadcast_chunk(
            self.panel_app, conn, "main", "all", "hello",
            transport=transport)
        self.assertEqual(sent, 1)
        self.assertTrue(done)
        self.assertEqual(probes, [True])
        # Caller's post-broadcast write (the log row in real
        # callers) must not die with SQLITE_BUSY_SNAPSHOT.
        master.set_setting(conn, "after_broadcast", "1")
        conn.commit()
        conn.close()
        self.assertEqual(
            self.db("SELECT value FROM settings WHERE "
                    "key='after_broadcast'")[0]["value"], "1")


def _visible_utf16(chunk):
    plain = re.sub(r"</?[a-zA-Z][^>]*>", "", chunk)
    return dns_sales._utf16_len(html_mod.unescape(plain))


class ChunkingTest(BlockersBase):
    def assert_chunks_ok(self, text):
        chunks = dns_sales._telegram_chunks(text)
        for chunk in chunks:
            self.assertLessEqual(_visible_utf16(chunk), 4096, chunk)
            # No entity cut in half at a boundary.
            self.assertIsNone(
                re.search(r"&(?:#\d*|#[xX][0-9a-fA-F]*|"
                          r"[a-zA-Z][a-zA-Z0-9]*)?$", chunk),
                chunk[-30:])
        return chunks

    def test_utf16_emoji_counted_double(self):
        chunks = self.assert_chunks_ok("😀" * 3000)
        self.assertEqual(len(chunks), 2)
        self.assertEqual(
            sum(_visible_utf16(c) for c in chunks), 6000)

    def test_entity_not_split_and_counted_parsed(self):
        chunks = self.assert_chunks_ok(
            "a" * 3999 + "&amp;" + "b" * 2000)
        self.assertTrue(chunks[0].endswith("&amp;"), chunks[0][-20:])
        self.assertEqual(_visible_utf16(chunks[0]), 4000)
        # Entity-heavy text that fits after parsing stays one
        # message even though its raw length is far over.
        self.assertEqual(
            len(dns_sales._telegram_chunks("&amp;" * 3000)), 1)

    def test_markup_closed_and_reopened(self):
        chunks = self.assert_chunks_ok(
            "<b>" + "x" * 3000 + "\n" + "y" * 3000 + "</b>")
        self.assertEqual(len(chunks), 2)
        self.assertTrue(chunks[0].endswith("</b>"))
        self.assertTrue(chunks[1].startswith("<b>"))
        chunks = self.assert_chunks_ok(
            '<a href="https://example.com/?a=1&amp;b=2">'
            + "z" * 5000 + "</a>")
        self.assertIn("example.com", chunks[1])

    def test_lines_and_long_line_preserved(self):
        chunks = self.assert_chunks_ok(
            "w" * 2000 + "\n\n" + "r" * 6000)
        self.assertEqual(sum(len(c) for c in chunks), 8001)
        chunks = self.assert_chunks_ok("خط اول\n" * 1000)
        # Every line survives; only the separator newline at a
        # chunk boundary is dropped (existing line semantics).
        self.assertEqual(
            sum(c.count("خط اول") for c in chunks), 1000)
        self.assertGreaterEqual(
            sum(_visible_utf16(c) for c in chunks), 6999)

    def test_faq_delivered_whole_past_3500(self):
        self.enable_main_sales()
        faq = "f" * 7000 + "\nFAQ-END-MARKER"
        conn = self.conn()
        master.set_setting(conn, "dns_sales_faq", faq)
        conn.commit()
        conn.close()
        bot = dns_sales.DnsSalesBot(
            self.panel_app, "main", transport=self.transport)
        bot.process_update(cb(111, "ds:rules:accept"))
        self.transport.calls.clear()
        bot.process_update(cb(111, "ds:faq"))
        texts = [p.get("text", "") for _m, p in
                 self.transport.calls if p.get("text")]
        self.assertGreaterEqual(len(texts), 2)
        for text in texts:
            self.assertLessEqual(_visible_utf16(text), 4096)
        joined = "".join(texts)
        self.assertIn("FAQ-END-MARKER", joined)
        self.assertEqual(joined.count("f"), 7000)
        # Buttons ride the last chunk.
        last = [p for _m, p in self.transport.calls
                if p.get("text")][-1]
        self.assertIn("reply_markup", last)


if __name__ == "__main__":
    unittest.main()
