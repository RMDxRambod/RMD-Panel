# -*- coding: utf-8 -*-
"""Round 78 (area B): scheduled-broadcast cancel status + pending
cap/list, ticket reply/close from answered, bulk_price floor."""
import os
import sys
import types
import unittest
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import dns_sales  # noqa: E402
from test_dns_sales import DnsSalesTest, cb, msg  # noqa: E402


class AreaBTest(DnsSalesTest):
    def post_section(self, form):
        req = types.SimpleNamespace(
            form=form, lang="fa", new_cookies=[])
        conn = self.conn()
        try:
            _status, headers, _body = \
                dns_sales._handle_sales_section_post(
                    self.panel_app, req, conn, dns_sales.MAIN,
                    "/admin/sales")
            conn.commit()
        finally:
            conn.close()
        return urllib.parse.unquote(
            dict(headers).get("Location", ""))

    def schedule_row(self, bid, send_at=None, sent_at=None,
                     sent_count=0, scope="main"):
        conn = self.conn()
        conn.execute(
            "INSERT INTO sales_scheduled_broadcasts(id,scope,"
            "audience,text,send_at,created_by,created_at,sent_at,"
            "sent_count) VALUES(?,?,'dns',?,?,?,?,?,?)",
            (bid, scope, "متن " + bid,
             send_at or self.clock[0] + 3600, "test",
             self.clock[0], sent_at, sent_count))
        conn.commit()
        conn.close()

    # -- broadcast cancel -------------------------------------------
    def test_cancel_statuses(self):
        now = self.clock[0]
        self.schedule_row("b-plain")
        self.schedule_row("b-partial", sent_count=3)
        self.schedule_row("b-sent", sent_at=now, sent_count=5)
        self.schedule_row("b-sending")
        conn = self.conn()
        dns_sales._ensure_broadcast_claims(conn)
        conn.execute(
            "INSERT INTO sales_broadcast_claims(id,claimed_at,"
            "attempts,last_error,lease_until,partial_sent) "
            "VALUES('b-sending',?,1,'',?,2)",
            (now, now + 600))
        conn.commit()

        self.assertEqual(
            dns_sales.cancel_scheduled_broadcast(
                conn, "main", "b-plain", now=now),
            {"status": "cancelled", "sent": 0})
        self.assertEqual(
            dns_sales.cancel_scheduled_broadcast(
                conn, "main", "b-partial", now=now),
            {"status": "partial", "sent": 3})
        self.assertEqual(
            dns_sales.cancel_scheduled_broadcast(
                conn, "main", "b-sent", now=now),
            {"status": "already_sent", "sent": 5})
        # Sending: NOT cancelled, row survives.
        self.assertEqual(
            dns_sales.cancel_scheduled_broadcast(
                conn, "main", "b-sending", now=now),
            {"status": "sending", "sent": 2})
        self.assertIsNotNone(conn.execute(
            "SELECT 1 FROM sales_scheduled_broadcasts "
            "WHERE id='b-sending'").fetchone())
        self.assertEqual(
            dns_sales.cancel_scheduled_broadcast(
                conn, "main", "b-gone", now=now),
            {"status": "not_found", "sent": 0})
        conn.commit()
        conn.close()

    def test_cancel_web_message_and_log_only_on_success(self):
        now = self.clock[0]
        self.schedule_row("b-sending")
        conn = self.conn()
        dns_sales._ensure_broadcast_claims(conn)
        conn.execute(
            "INSERT INTO sales_broadcast_claims(id,claimed_at,"
            "attempts,last_error,lease_until,partial_sent) "
            "VALUES('b-sending',?,1,'',?,0)", (now, now + 600))
        conn.commit()
        conn.close()
        location = self.post_section({
            "section": "bcast", "action": "cancel:b-sending"})
        self.assertIn("err=", location)
        self.assertIn("در حال ارسال", location)
        self.assertEqual(self.db(
            "SELECT COUNT(*) AS c FROM sales_admin_log "
            "WHERE action='broadcast_cancel'")[0]["c"], 0)
        # A real cancel logs and notes.
        self.schedule_row("b-plain")
        location = self.post_section({
            "section": "bcast", "action": "cancel:b-plain"})
        self.assertNotIn("err=", location)
        self.assertEqual(self.db(
            "SELECT COUNT(*) AS c FROM sales_admin_log "
            "WHERE action='broadcast_cancel'")[0]["c"], 1)

    # -- pending cap + list -----------------------------------------
    def test_pending_cap_web_and_count(self):
        for i in range(dns_sales.MAX_PENDING_SCHEDULED):
            self.schedule_row("b-%03d" % i)
        location = self.post_section({
            "section": "bcast", "action": "schedule",
            "audience": "dns", "broadcast_text": "سلام",
            "delay_hours": "2"})
        self.assertIn("err=", location)
        self.assertIn("سقف", location)
        self.assertEqual(self.db(
            "SELECT COUNT(*) AS c FROM "
            "sales_scheduled_broadcasts")[0]["c"],
            dns_sales.MAX_PENDING_SCHEDULED)

    def test_web_list_pending_first_up_to_cap(self):
        # 12 pending + 1 sent: the old mixed LIMIT 10 hid
        # pending rows; now every pending shows, sent last.
        for i in range(12):
            self.schedule_row("p-%02d" % i,
                              send_at=self.clock[0] + i * 60)
        self.schedule_row("s-1", sent_at=self.clock[0],
                          sent_count=7)
        self.enable_main_sales()
        self.client.cookies["wpd_lang"] = "fa"
        body = self.client.get(
            "/admin/sales?tab=bcast")["body"]
        for i in range(12):
            self.assertIn("متن p-%02d" % i, body)
        self.assertLess(body.index("متن p-11"),
                        body.index("متن s-1"))

    # -- tickets from answered --------------------------------------
    def seed_ticket(self, tid="t1", status="answered"):
        conn = self.conn()
        conn.execute(
            "INSERT INTO sales_tickets(id,scope,"
            "telegram_user_id,username,text,status,created_at,"
            "answered_at,answered_by,reply_text) VALUES(?,"
            "'main','111','buyer','help',?,?,?,?,?)",
            (tid, status, self.clock[0],
             self.clock[0] if status == "answered" else None,
             "999" if status == "answered" else "",
             "پاسخ اول" if status == "answered" else ""))
        conn.commit()
        conn.close()

    def test_ticket_close_from_answered_web(self):
        self.seed_ticket()
        location = self.post_section({
            "section": "tickets", "action": "close",
            "ticket_id": "t1"})
        self.assertNotIn("err=", location)
        self.assertEqual(self.db(
            "SELECT status FROM sales_tickets WHERE id='t1'"
        )[0]["status"], "closed")
        # Closing again: the already-closed error is now true.
        location = self.post_section({
            "section": "tickets", "action": "close",
            "ticket_id": "t1"})
        self.assertIn("قبلاً بسته شده", location)

    def test_ticket_reply_from_answered_web(self):
        self.enable_main_sales()
        self.seed_ticket()
        location = self.post_section({
            "section": "tickets", "action": "reply",
            "ticket_id": "t1", "reply_text": "پاسخ دوم"})
        self.assertNotIn("err=", location)
        row = self.db(
            "SELECT status,reply_text FROM sales_tickets "
            "WHERE id='t1'")[0]
        self.assertEqual(row["status"], "answered")
        self.assertEqual(row["reply_text"], "پاسخ دوم")
        self.assertTrue(any(
            "پاسخ دوم" in t for t in self.sent_texts()))

    def test_ticket_reply_from_answered_bot(self):
        self.enable_main_sales()
        self.seed_ticket()
        bot = dns_sales.DnsSalesBot(
            self.panel_app, "main", transport=self.transport)
        bot.process_update(cb(999, "ds:adm:reply:111:t1"))
        bot.process_update(msg(999, "پاسخ دوم ربات"))
        row = self.db(
            "SELECT status,reply_text FROM sales_tickets "
            "WHERE id='t1'")[0]
        self.assertEqual(row["reply_text"], "پاسخ دوم ربات")
        self.assertTrue(any(
            "پاسخ دوم ربات" in t for t in self.sent_texts()))

    # -- bulk price ---------------------------------------------------
    def test_bulk_price_floor_and_no_change(self):
        cheap = self.add_offer("main", price=5)
        conn = self.conn()
        conn.execute(
            "UPDATE sales_offers SET price=5 WHERE id=?",
            (cheap,))
        conn.commit()
        conn.close()
        location = self.post_section({
            "section": "plans", "bulk_percent": "-90",
            "bulk_enabled_only": "1"})
        self.assertNotIn("err=", location)
        self.assertEqual(self.db(
            "SELECT price FROM sales_offers WHERE id=?",
            (cheap,))[0]["price"], 1)
        # Repeat: nothing changes, and it says so.
        location = self.post_section({
            "section": "plans", "bulk_percent": "-90",
            "bulk_enabled_only": "1"})
        self.assertIn("هیچ پلنی تغییر نکرد", location)
        self.assertEqual(self.db(
            "SELECT price FROM sales_offers WHERE id=?",
            (cheap,))[0]["price"], 1)
        # Percent 0 from the bulk form is also a no-change.
        location = self.post_section({
            "section": "plans", "bulk_percent": "0"})
        self.assertIn("هیچ پلنی تغییر نکرد", location)


if __name__ == "__main__":
    unittest.main()
