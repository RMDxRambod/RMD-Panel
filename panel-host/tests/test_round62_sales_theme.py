# -*- coding: utf-8 -*-
"""Round 62 (sales/theme section): inline theme CSS first
declaration, extra-admin abuse controls."""
import inspect
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))

import app as panel  # noqa: E402
import dns_sales  # noqa: E402


class InlineThemeCssTest(unittest.TestCase):
    def test_first_inline_declaration_dropped(self):
        # Round 62: behavior/-moz-binding as the FIRST style=""
        # declaration survived (no preceding '{'/';'); the same
        # declaration inside a block was dropped.
        for css in ("behavior:url(x.htc)",
                    "-moz-binding:url(x.xml#x)",
                    "-o-link:url(x)",
                    "behavior : url(x.htc); color:red"):
            cleaned = panel._clean_theme_css(css, inline=True)
            self.assertNotIn("behavior", cleaned, css)
            self.assertNotIn("-moz-binding", cleaned, css)
            self.assertNotIn("-o-link", cleaned, css)
        # Ordinary inline declarations survive untouched.
        self.assertEqual(
            panel._clean_theme_css("color:red", inline=True),
            "color:red")
        # A selector named like the property is not a
        # declaration and stays (block mode unchanged).
        self.assertIn(
            "behavior",
            panel._clean_theme_css(".behavior{color:red}"))


class ExtraAdminAbuseControlsTest(unittest.TestCase):
    def test_pending_and_antispam_primary_only(self):
        # Round 62: an extra admin could set pending_limit=0
        # (unlimited unpaid orders) or antispam_max=0 (spam
        # gate off) from the bot; both gates must name them.
        callback_src = inspect.getsource(
            dns_sales.DnsSalesBot.admin_callback)
        self.assertIn('"pending_limit", "antispam_max"',
                      callback_src)
        typed_src = inspect.getsource(
            dns_sales.DnsSalesBot.admin_message)
        self.assertIn('"sched_text"', typed_src)
        self.assertIn('"offer_new_price"', typed_src)


if __name__ == "__main__":
    unittest.main()
