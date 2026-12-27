# -*- coding: utf-8 -*-
"""Round-22 host parity: manual IP on the reseller create form.

The create form carries the registered-IP field, a private router
address is refused with a clear Persian error, Persian digits are
accepted for a public address, and the device cap bounds the list.
"""
import os
import sys
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))

import app as panel  # noqa: E402


def parse(registered_ip, max_clients="2", lang="fa"):
    req = types.SimpleNamespace(lang=lang, form={
        "customer": "", "username": "buyer1", "plan": "gaming",
        "registered_ip": registered_ip,
        "traffic_cap_gb": "0", "traffic_cap_unlimited": "1",
        "max_clients": max_clients, "expires_at_input": "",
        "download_enabled": "1", "custom_policies_mode": "inherit",
        "note": "", "traffic_reset_cycle": "",
    }, form_multi={"custom_policy": list(panel.PLAN_POLICY_KEYS)})
    return panel.parse_node_user_form(req)


class ResellerManualIpCreateTest(unittest.TestCase):
    def test_create_form_has_ip_field(self):
        html = panel._user_form_fields(
            "fa", {"plan": "gaming", "registered_ip": ""},
            allowed_plans=["gaming"], max_clients_cap=5)
        self.assertIn('name="registered_ip"', html)
        self.assertIn("ثبت IP", html)

    def test_private_router_ip_refused_in_persian(self):
        for bad in ("192.168.1.5", "10.0.0.5", "172.16.0.5",
                    "۱۹۲.۱۶۸.۱.۵"):
            values, error = parse(bad)
            self.assertIsNone(values, bad)
            self.assertIn("IP عمومی اینترنت", error, bad)
            self.assertIn("192.168", error, bad)

    def test_public_ip_with_persian_digits_saved(self):
        values, error = parse("8.8.8.8, ۸.۸.۴.۴")
        self.assertIsNone(error)
        self.assertEqual(values["registered_ip"], "8.8.8.8,8.8.4.4")

    def test_device_cap_bounds_manual_ips(self):
        values, error = parse("8.8.8.8,8.8.4.4", max_clients="1")
        self.assertIsNone(values)
        self.assertIn("سقف", error)

    def test_empty_ip_still_creates(self):
        values, error = parse("")
        self.assertIsNone(error)
        self.assertEqual(values["registered_ip"], "")


if __name__ == "__main__":
    unittest.main()
