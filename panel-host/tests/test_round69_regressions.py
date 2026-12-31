import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import app as panel

class Round69(unittest.TestCase):
    def test_force_proxy_without_proxy_is_diagnostic_not_direct(self):
        import urllib.request
        old = urllib.request.getproxies
        urllib.request.getproxies = lambda: {}
        try:
            with self.assertRaises(OSError) as ctx:
                panel._update_urlopen(
                    urllib.request.Request(
                        "https://github.com/RMDxRambod/RMD-Panel/releases/latest/download/panel-version.json"),
                    force_proxy=True)
            self.assertIn("ambient proxy unavailable", str(ctx.exception))
        finally:
            urllib.request.getproxies = old

if __name__ == "__main__":
    unittest.main()
