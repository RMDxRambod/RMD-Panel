import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import dns_sales

class ChargeSuggestions(unittest.TestCase):
    def test_min_200k_starts_at_200k(self):
        out = dns_sales.effective_charge_amounts(
            [50000,100000,200000,500000], 200000)
        self.assertEqual(out[0], 200000)
        self.assertTrue(all(a >= 200000 for a in out))
        self.assertNotIn(50000, out)
    def test_all_below_min(self):
        out = dns_sales.effective_charge_amounts([50000], 200000)
        self.assertEqual(out[0], 200000)
        self.assertTrue(all(a >= 200000 for a in out))
    def test_min_inserted(self):
        out = dns_sales.effective_charge_amounts([500000], 200000)
        self.assertEqual(out[0], 200000)
    def test_max_respected(self):
        out = dns_sales.effective_charge_amounts(
            [50000,500000], 200000, 300000)
        self.assertTrue(all(200000 <= a <= 300000 for a in out))
    def test_sources_use_helper(self):
        here = os.path.dirname(__file__)
        for name in ("dns_sales.py","miniapp.py"):
            src = open(os.path.join(here,"..",name),
                       encoding="utf-8").read()
            self.assertIn("effective_charge_amounts", src)
    def test_delivery_template_markers(self):
        here = os.path.dirname(__file__)
        for name in ("dns_sales.py","miniapp.py","app.py"):
            src = open(os.path.join(here,"..",name),
                       encoding="utf-8").read()
            self.assertIn("پنل شما آماده است", src, name)
            # Miniapp copy label is honest about the missing
            # password (round 10); delivery texts keep theirs.
            self.assertIn(
                "کپی آدرس و نام کاربری (بدون رمز)"
                if name == "miniapp.py" else "کپی اطلاعات ورود",
                src, name)
if __name__ == "__main__":
    unittest.main()
