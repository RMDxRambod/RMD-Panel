# -*- coding: utf-8 -*-
"""Round 40: inconclusive is not ready; bot/receipt/renewal guards."""
import inspect, os, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import app as master
import dns_sales

class Round40Test(unittest.TestCase):
    def test_inconclusive_not_ready(self):
        src = inspect.getsource(master.gateway_guide)
        self.assertIn("ext_fresh and ext_dot_ok)", src)
        self.assertIn("ext_fresh and ext_doh_ok)", src)
        self.assertNotIn("ext_dot_ok or ext_dot_inc))", src.split("dot_ready =")[1].split("doh_ready =")[0])

    def test_doh_control_only_443(self):
        src = inspect.getsource(master._external_transport_probe)
        self.assertIn('_probe_doh("cloudflare-dns.com", 443', src)
        self.assertNotIn('_probe_doh("cloudflare-dns.com", doh_port', src)

    def test_401_not_doh_success(self):
        src = inspect.getsource(master._external_transport_probe)
        self.assertNotIn("resp.status == 401", src)

    def test_extra_admin_guards(self):
        src = inspect.getsource(dns_sales.DnsSalesBot.admin_callback)
        self.assertIn('"subtoggle", "paneltoggle"', src)
        self.assertIn('"trial_days"', src)

    def test_renew_ownership_at_create(self):
        src = inspect.getsource(dns_sales.create_order)
        self.assertIn("if renew_user_id:", src)
        self.assertLess(src.index("if renew_user_id:"), src.index('if offer["kind"] == "reseller":'))

if __name__ == "__main__":
    unittest.main()
