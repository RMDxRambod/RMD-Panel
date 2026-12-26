# -*- coding: utf-8 -*-
"""Round 19 customer report: resellers could not set client IPs."""
import os, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_user_form_registered_ip import UserFormRegisteredIpTest  # noqa: E402

class ResellerSetsClientIpTest(UserFormRegisteredIpTest):
    def test_reseller_add_delete_reset_and_persistence(self):
        rc = self.make_reseller()
        resp = rc.post_form("/reseller/users/new", {
            "node_id": "node1", "customer": "C", "username": "dave",
            "plan": "gaming", "traffic_cap_gb": "10",
            "max_clients": "2", "expires_at_input": ""})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        uid = self.user("dave")["id"]
        # Add two IPs directly as the reseller.
        resp = rc.post_form("/reseller/users/%s/edit" % uid, {
            "customer": "C", "username": "dave", "plan": "gaming",
            "registered_ip": "203.0.113.50, 198.51.100.50",
            "traffic_cap_gb": "10", "max_clients": "2",
            "expires_at_input": ""})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        self.assertEqual(self.user("dave")["registered_ip"],
                         "203.0.113.50,198.51.100.50")
        # Persistence: a day later nothing expires silently.
        self.clock[0] += 86400
        self.assertEqual(self.user("dave")["registered_ip"],
                         "203.0.113.50,198.51.100.50")
        # Delete one, then reset all.
        resp = rc.post_form("/reseller/users/%s/edit" % uid, {
            "customer": "C", "username": "dave", "plan": "gaming",
            "registered_ip": "203.0.113.50",
            "traffic_cap_gb": "10", "max_clients": "2",
            "expires_at_input": ""})
        self.assertEqual(resp["status"], 302)
        self.assertEqual(self.user("dave")["registered_ip"], "203.0.113.50")
        resp = rc.post_form("/reseller/users/%s/edit" % uid, {
            "customer": "C", "username": "dave", "plan": "gaming",
            "registered_ip": "", "traffic_cap_gb": "10",
            "max_clients": "2", "expires_at_input": ""})
        self.assertEqual(resp["status"], 302)
        self.assertEqual(self.user("dave")["registered_ip"], "")
        # Invalid IP and over-cap are refused, nothing saved.
        for bad in ("not-an-ip", "203.0.113.1,203.0.113.2,203.0.113.3"):
            resp = rc.post_form("/reseller/users/%s/edit" % uid, {
                "customer": "C", "username": "dave", "plan": "gaming",
                "registered_ip": bad, "traffic_cap_gb": "10",
                "max_clients": "2", "expires_at_input": ""})
            self.assertNotEqual(resp["status"], 302, bad)
            self.assertEqual(self.user("dave")["registered_ip"], "")

if __name__ == "__main__":
    unittest.main()

class NoPasswordRegisterTest(UserFormRegisteredIpTest):
    def test_master_opt_in_registers_without_password(self):
        import app as master
        rc = self.make_reseller()
        resp = rc.post_form("/reseller/users/new", {
            "node_id": "node1", "customer": "C", "username": "erin",
            "plan": "gaming", "traffic_cap_gb": "10",
            "max_clients": "1", "expires_at_input": ""})
        self.assertEqual(resp["status"], 302)
        page = rc.get("/reseller/users")["body"]
        import re
        token = re.findall(r"/sub/(rmd_sub_[A-Za-z0-9_-]+)", page)[-1]
        # Default: no password is refused.
        resp = self.client.post_form("/sub/%s/register-ip" % token,
                                     {"reg_password": ""}, csrf=False)
        self.assertEqual(self.user("erin")["registered_ip"], "")
        # Master turns the option on in general settings.
        conn = self.conn()
        master.set_setting(conn, "ip_register_no_password", "1")
        conn.commit(); conn.close()
        resp = self.client.post_form("/sub/%s/register-ip" % token,
                                     {"reg_password": ""}, csrf=False)
        self.assertEqual(resp["status"], 200, resp["body"][:300])
        self.assertEqual(self.user("erin")["registered_ip"], "198.51.100.7")
