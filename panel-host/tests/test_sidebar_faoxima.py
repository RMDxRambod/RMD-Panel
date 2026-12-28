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
                      "پنل تحت وب ربات", "نسخه"):
            self.assertIn(label, html)
        self.assertIn('class="side-collapse"', html)
        self.assertIn("/admin/settings?tab=update", html)
        self.assertNotIn("پلتفرم", html)

    def test_sales_tree_inside_collapsible(self):
        html = render("/admin/sales", {"tab": "sales"})
        self.assertIn("sales-tree", html)
        self.assertIn("فروش و حالت فروش", html)
        # tree lives inside the sidebar, after the sales summary
        aside = html[html.index('<aside class="sidebar" id="app-sidebar">'):]
        self.assertLess(aside.index("پنل تحت وب ربات"),
                        aside.index("sales-tree"))

    def test_sales_last_accordion_with_three_groups(self):
        # From any page: bot web panel is the last sidebar item, an
        # accordion (not a link into the page), with مدیریت /
        # پیکربندی / تنظیمات underneath, each expandable itself.
        html = render()
        aside = html[html.index('<aside class="sidebar" id="app-sidebar">'):
                     html.index("</aside>")]
        self.assertNotIn('href="/admin/sales"', aside)
        self.assertGreater(aside.index("پنل تحت وب ربات"),
                           aside.index("تم‌های اشتراک"))
        self.assertGreater(aside.index("پنل تحت وب ربات"),
                           aside.index("تنظیمات"))
        tree = aside[aside.index("sales-tree"):]
        for group in ("مدیریت", "پیکربندی", "تنظیمات"):
            self.assertIn(group, tree)
        self.assertEqual(tree.count('class="tree-settings"'), 3)
        # items of each group are nested under it
        self.assertLess(tree.index("مدیریت"),
                        tree.index("آمادگی فروش"))
        self.assertLess(tree.index("پیکربندی"),
                        tree.index("فروش و حالت فروش"))
        self.assertLess(tree.index("تنظیمات", tree.index("پیکربندی")),
                        tree.index("متن‌های ربات"))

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
