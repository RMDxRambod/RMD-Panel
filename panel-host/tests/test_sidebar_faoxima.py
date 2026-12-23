import types
import unittest

import app
import dns_sales


def render(path="/admin/dashboard", query=None, extra=""):
    req = types.SimpleNamespace(lang="fa", path=path, query=query or {},
                                admin_name="admin", neon="")
    req.sidebar_extra = extra
    return app.page(req, "داشبورد", "<p>x</p>", authed=True,
                    csrf="x").decode()


class SidebarFaoximaTest(unittest.TestCase):
    def test_master_sections_and_collapsible_settings(self):
        html = render()
        for label in ("منوی اصلی", "مدیریت", "پیکربندی",
                      "پنل تحت وب ربات", "Version"):
            self.assertIn(label, html)
        self.assertIn('class="side-collapse"', html)
        self.assertIn("/admin/settings?tab=update", html)
        self.assertNotIn("پلتفرم", html)

    def test_sales_tree_inside_collapsible(self):
        extra = dns_sales._sales_tabs("fa", "/admin/sales", "sales",
                                      dns_sales.MAIN)
        html = render("/admin/sales", {"tab": "sales"}, extra)
        self.assertIn("sales-tree", html)
        self.assertIn("فروش و حالت فروش", html)
        # tree lives inside the sidebar, after the sales summary
        aside = html[html.index('<aside class="sidebar">'):]
        self.assertLess(aside.index("پنل تحت وب ربات"),
                        aside.index("sales-tree"))

    def test_settings_no_top_tabs(self):
        head = app.settings_tabs("fa", "general")
        self.assertNotIn('class="tabs"', head)
        self.assertNotIn("/admin/settings?tab=", head)
        self.assertEqual(app._settings_tabs_html("fa", "profile"), "")
        self.assertEqual(
            app._theme_tabs_html("fa", "/admin/themes", "builtin"), "")
        html = render("/admin/settings", {"tab": "update"})
        self.assertIn("/admin/settings?tab=general", html)
        self.assertIn("تم‌های اشتراک", html)


if __name__ == "__main__":
    unittest.main()
