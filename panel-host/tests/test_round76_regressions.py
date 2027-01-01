# -*- coding: utf-8 -*-
"""Round 76: update lane budgets/stall grace, transient tokens."""
import os, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
import app as panel


class Round76Test(unittest.TestCase):
    def test_check_budget_not_starving_lanes(self):
        # 60s total gave each lane 9-18s for two redirect legs.
        # Round 77: 150s guaranteed a >2min check; 120s with
        # reserved lane slices + deadline enforcement is the
        # budget (version leg 60s: curl ~30 + python ~30).
        self.assertGreaterEqual(
            panel._UPDATE_CHECK_DEADLINE_SECONDS, 120.0)
        self.assertLessEqual(
            panel._UPDATE_CHECK_DEADLINE_SECONDS, 120.0)
        self.assertGreaterEqual(
            panel._UPDATE_CHECK_LEASE_SECONDS,
            panel._UPDATE_CHECK_DEADLINE_SECONDS + 60)
        # Round 78: 30s equalled the whole metadata slice
        # (stall kill could never fire); cap is 12s and
        # the per-leg budget is min(12, slice/2).
        self.assertEqual(
            panel._CURL_METADATA_STALL_SECONDS, 12.0)
        self.assertEqual(panel._curl_stall_budgets(30.0)[0],
                         12.0)
        self.assertEqual(panel._curl_stall_budgets(16.0)[0],
                         8.0)

    def test_transient_tokens_keep_lanes(self):
        for msg in ("DNS resolution busy",
                    "certificate verify failed",
                    "ambient proxy unavailable"):
            self.assertTrue(
                panel._is_transient_download_error(OSError(msg)),
                msg)


if __name__ == "__main__":
    unittest.main()
