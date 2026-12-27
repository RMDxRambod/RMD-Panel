#!/usr/bin/env python3
"""Round 22 DNS pair: installer preserves the node's distinct
second address (secondary_bind_ip/secondary_public_ip) across
reinstall/update, validates it in node.json, and Lorena's
install command stays byte-identical."""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
INSTALLER = (ROOT / "scripts" / "install-rmd-node.sh").read_text(
    encoding="utf-8")
LORENA_CMD = ("curl -fsSL https://github.com/RMDxRambod/RMD-Panel"
              "/releases/latest/download/install-rmd-node.sh"
              " | sudo bash -s -- install")


class SecondaryPreservedTest(unittest.TestCase):
    def test_allowlisted_and_preserved(self):
        self.assertIn('"secondary_bind_ip"', INSTALLER)
        self.assertIn('"secondary_public_ip"', INSTALLER)
        self.assertIn("secondary_bind_ip) secondary_bind_ip=",
                      INSTALLER)
        self.assertIn(
            "secondary_public_ip) secondary_public_ip=", INSTALLER)
        # Distinct from primary or dropped, never duplicated.
        self.assertIn(
            '[ "${secondary_bind_ip}" != "${BIND_IP}" ]', INSTALLER)

    def test_lorena_command_unchanged(self):
        docs = (ROOT / "docs" / "QUICKSTART-FA.md").read_text(
            encoding="utf-8")
        self.assertIn(LORENA_CMD, docs)


if __name__ == "__main__":
    unittest.main()
