# -*- coding: utf-8 -*-
"""Mobile responsive regression tests for the master panel CSS.

The dashboard was reported clipped on a real phone (RTL): cards and the
topbar overflowed the viewport and several tables scrolled sideways.
These tests pin the CSS contract that keeps 320-430px layouts inside
the viewport in both directions; the visual audit (Playwright, widths
320/360/390/430, fa+en) is run manually against a seeded local server.

Run from license-server/:  python3 -m unittest tests.test_responsive_css -v
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as master  # noqa: E402
from test_license_server import login, make_client  # noqa: E402

CSS = master.CSS


class ResponsiveCssContractTest(unittest.TestCase):
    def test_no_horizontal_page_scroll(self):
        self.assertIn("html,body{overflow-x:clip;max-width:100%}", CSS)

    def test_topbar_search_can_shrink(self):
        # Without min-width:0 the search input's intrinsic size pushes
        # language/profile out of the topbar on narrow phones.
        self.assertIn(".top-search{min-width:0}", CSS)
        self.assertIn(".top-search input{min-width:0}", CSS)
        self.assertIn(".top-actions{flex:none}", CSS)

    def test_stat_cards_two_columns_on_mobile(self):
        self.assertIn(
            "@media(max-width:980px){.stats{"
            "grid-template-columns:repeat(2,minmax(0,1fr))}", CSS)

    def test_every_table_becomes_cards_on_mobile(self):
        # Generic card rules must cover non-.responsive tables too
        # (dashboard analytics, bot-settings editors, bulk results).
        self.assertIn(".table-wrap{overflow:visible;margin:0;padding:0}",
                      CSS)
        self.assertIn("table,tbody,thead{display:block;width:100%}", CSS)
        self.assertIn("table td{display:flex;flex-wrap:wrap", CSS)
        self.assertIn("table td:not([data-label])", CSS)
        # The old 540px min-width (sideways scroll) is overridden later
        # in the stylesheet, so the override must come after it.
        self.assertIn(".table-wrap table:not(.responsive){min-width:0}",
                      CSS)
        self.assertGreater(
            CSS.index(".table-wrap table:not(.responsive){min-width:0}"),
            CSS.index(".table-wrap table:not(.responsive){min-width:540px}"))

    def test_modal_is_safe_full_width_sheet(self):
        self.assertIn(".modal-box{max-width:min(560px,calc(100vw - 32px))}",
                      CSS)
        self.assertIn("max-height:94dvh", CSS)
        self.assertIn(".modal-box .form-foot{position:sticky;bottom:0", CSS)
        self.assertIn("env(safe-area-inset-bottom)", CSS)

    def test_bottom_nav_does_not_cover_content(self):
        self.assertIn(
            "main{padding:16px 12px calc(104px + env(safe-area-inset-bottom))}",
            CSS)
        self.assertIn(".side-nav a span{max-width:100%", CSS)

    def test_tabs_wrap_instead_of_squeezing(self):
        self.assertIn(".tabs a{flex:1 1 40%", CSS)

    def test_menus_stay_inside_viewport(self):
        self.assertIn(".menu{max-width:calc(100vw - 24px)}", CSS)
        self.assertIn(".menu{min-width:min(200px,calc(100vw - 24px))}", CSS)

    def test_form_text_16px_on_mobile(self):
        self.assertIn("input,select,textarea,.top-search input{font-size:16px}",
                      CSS)

    def test_svg_icons_not_stretched(self):
        # max-width:100% on svg breaks icon sizing (antd/master icons
        # are sized by font/CSS, not by their container).
        self.assertNotIn("img,svg,video{max-width:100%}", CSS)
        self.assertIn("img,video{max-width:100%}", CSS)


class ResponsivePageShellTest(unittest.TestCase):
    def test_viewport_and_direction(self):
        client = make_client(self)
        login(client)
        client.get("/lang/fa")
        resp = client.get("/admin/dashboard")
        self.assertEqual(resp["status"], 200)
        self.assertIn(
            '<meta name="viewport" content="width=device-width,initial-scale=1">',
            resp["body"])
        self.assertIn('<html lang="fa" dir="rtl">', resp["body"])
        client.get("/lang/en")
        resp = client.get("/admin/licenses")
        self.assertIn('<html lang="en" dir="ltr">', resp["body"])


if __name__ == "__main__":
    unittest.main()
