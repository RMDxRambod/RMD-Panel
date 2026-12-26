"""Host/server panel parity: same sidebar path, section names,
button labels and token-choice wording for shared features.
Only physical differences (DNS engine/ports on shared hosting,
cPanel certificate, file-based host update vs server binary)
may differ; they must not rename or move a shared feature."""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HOST = (ROOT / "panel-host/app.py").read_text(encoding="utf-8")
LAYOUT = (ROOT / "frontend/src/layout/AppLayout.tsx").read_text(
    encoding="utf-8")
I18N = (ROOT / "frontend/src/i18n/index.ts").read_text(encoding="utf-8")
UNIFIED = (ROOT / "frontend/src/pages/Unified.tsx").read_text(
    encoding="utf-8")


def order(text, needles):
    return [text.index(n) for n in needles]


class PanelParityLabelsTest(unittest.TestCase):
    def test_sidebar_labels_match(self):
        for fa in ("داشبورد", "نودها", "کاربران", "نماینده‌ها",
                   "تنظیمات", "سیاست‌ها", "کوئری‌های زنده",
                   "راهنمای اتصال", "تم‌های اشتراک", "درگاه API",
                   "پنل تحت وب ربات"):
            self.assertTrue(fa in HOST, fa)
            self.assertTrue(fa in I18N, fa)
        # Old host-only names are gone.
        self.assertTrue('"لاگ‌ها"' not in HOST)
        self.assertTrue('"نود من"' not in HOST)

    def test_sidebar_order_match(self):
        host_admin = HOST[HOST.index('    links = (\n        side_section("Main menu"'):]
        host_order = order(host_admin, [
            '"/admin/dashboard"', '"/admin/nodes"', '"/admin/users"',
            '"/admin/resellers"', '"settings"', '"/admin/policies"',
            '"/admin/logs"', '"/admin/guide"', '"theme"',
            '"/admin/api"', "sales_item)"])
        self.assertEqual(host_order, sorted(host_order))
        server_order = order(LAYOUT[LAYOUT.index('const configChildren'):], [
            "key: 'settings'", "'/policies'", "'/logs'", "'/guide'",
            "key: 'themes'", "'/api'", "key: 'sales'",
            "'/overview'", "'/servers'", "'/clients'", "'/resellers'"])
        self.assertEqual(server_order, sorted(server_order))

    def test_reinstall_button_path_and_token_choice_match(self):
        # Both: Nodes -> Actions -> Reinstall node, same button name,
        # same two token choices in the same order.
        self.assertTrue("<h3>%s</h3><h3>%s</h3>" in HOST)
        self.assertTrue('"Actions" if en else "عملیات"' in HOST)
        self.assertTrue('"Reinstall node" if en else "نصب مجدد نود"' in HOST)
        self.assertTrue("title: L(f, 'عملیات', 'Actions')" in UNIFIED)
        self.assertTrue("L(f, 'نصب مجدد نود', 'Reinstall node')" in UNIFIED)
        host_form = HOST[HOST.index('name="reinstall_token_mode"'):]
        server_modal = UNIFIED[UNIFIED.index("reinstallStep === 'choose'"):]
        for text in (host_form, server_modal):
            self.assertTrue("همان توکن قبلی (پیش‌فرض)" in text)
            self.assertTrue("توکن جدید" in text)
            self.assertLess(text.index("همان توکن قبلی (پیش‌فرض)"),
                            text.index("توکن جدید"))


if __name__ == "__main__":
    unittest.main()
