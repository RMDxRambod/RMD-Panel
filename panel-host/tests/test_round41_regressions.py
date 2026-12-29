# -*- coding: utf-8 -*-
"""Round 41: ufw.lock helper path, config-version lag guard."""
import inspect, os, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import app as master

REPO = os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))

class Round41Test(unittest.TestCase):
    def test_helper_unit_can_take_ufw_lock(self):
        with open(os.path.join(REPO, "scripts",
                               "install-rmd-node.sh"),
                  encoding="utf-8") as fh:
            src = fh.read()
        self.assertIn("-/run/ufw.lock", src)
        self.assertIn("-/run/xtables.lock", src)

    def test_lagging_node_gets_full_snapshot(self):
        src = inspect.getsource(master.gateway_config)
        self.assertIn("applied_version", src)
        self.assertIn('int(applied_version) < int(gateway["config_version"]',
                      src)

    def test_secondary_dns_still_empty(self):
        src = inspect.getsource(master.gateway_guide)
        self.assertNotIn("8.8.8.8", src)
        self.assertNotIn("1.1.1.1", src)

if __name__ == "__main__":
    unittest.main()
