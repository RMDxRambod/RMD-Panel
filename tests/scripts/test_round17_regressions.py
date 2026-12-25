#!/usr/bin/env python3
"""Round 17 regressions: installer/node/update/backup audit.

Script-side pins (the Go behaviour lives in
internal/nodeagent/round17_test.go):
3. update service StartLimit + helper routes ANY request entry
   (symlink/corrupt) to the applier that parks it
4. unit timeout accounting (flock+download+run+queue < 2400s)
5. per-connection result/cooldown cleanup on keep-data/uninstall
   Lorena's install command stays byte-identical.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_rmd_node_installer import IP1, InstallerTestCase  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts"


def read(name):
    return (SCRIPTS / name).read_text(encoding="utf-8")


class NodeRound17Test(InstallerTestCase):
    def test_update_unit_start_limit_and_timeout(self):
        resp = self.install("node1", IP1)
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        unit = (self.srv.root /
                "etc/systemd/system/rmd-node-node1-update.service"
                ).read_text(encoding="utf-8")
        self.assertIn("TimeoutStartSec=2400s", unit)
        # Round 17: a permanently failing helper must not
        # hot-loop on the path unit's PathExists.
        self.assertIn("StartLimitIntervalSec=600", unit)
        self.assertIn("StartLimitBurst=10", unit)
        # StartLimit belongs to [Unit], before [Service].
        self.assertLess(unit.index("StartLimitBurst"),
                        unit.index("[Service]"))

    def test_helper_routes_any_request_entry_to_applier(self):
        text = read("install-rmd-node.sh")
        # Symlink/FIFO/corrupt request or processing entries go
        # to the Go applier (which parks them as .bad); the old
        # regular-file-only gate left them for the path unit to
        # re-trigger on forever.
        self.assertIn('[ -e "${REINSTALL_REQ}" ] || [ -L "${REINSTALL_REQ}" ]',
                      text)
        self.assertIn('[ -e "${REINSTALL_PROC}" ] || [ -L "${REINSTALL_PROC}" ]',
                      text)
        self.assertNotIn(
            '{ [ -f "${REINSTALL_REQ}" ] && [ ! -L "${REINSTALL_REQ}" ]; }',
            text)

    def test_keep_data_cleanup_covers_per_connection_results(self):
        text = read("install-rmd-node.sh")
        # Both cleanup sites (keep-data reinstall + uninstall
        # --keep-data) drop per-connection results, parked bad
        # requests and the cooldown record.
        self.assertEqual(text.count("reinstall-result-*.json"), 2)
        self.assertEqual(text.count("reinstall-cooldown.json"), 2)
        self.assertEqual(text.count("reinstall-request.json.bad"), 2)
        self.assertEqual(
            text.count("reinstall-request.json.processing.bad"), 2)

    def test_lorena_install_command_unchanged(self):
        text = read("install-rmd-node.sh")
        self.assertIn(
            "curl -fsSL https://github.com/RMDxRambod/RMD-Panel/"
            "releases/latest/download/install-rmd-node.sh | "
            "sudo bash -s -- install", text)


if __name__ == "__main__":
    unittest.main()
