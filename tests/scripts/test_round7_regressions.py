"""Round 7 regressions (bugs 1,3,4,5,9,10,11,12,14).

Behavioral identity-health coverage lives in test_panel_health /
test_update; here the cross-script contracts are pinned: shared
locks, helper rollback completeness, state sync, deadline
sharing, explicit restore layout, uninstall helper removal and
migrate archive safety.
"""
import pathlib
import re
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]


def read(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


class SharedLockTests(unittest.TestCase):
    def test_panel_lock_shared(self):
        installer = read("scripts/install-rmd-panel.sh")
        rmd = read("scripts/rmd.sh")
        restore = read("scripts/restore.sh")
        for text in (installer, rmd, restore):
            self.assertIn("/run/lock/rmd-panel-install.lock", text)
        # Helper template inside the installer takes the same lock
        # and passes it held to the installer it runs.
        # Round 15: the helper opens the same lock safely
        # (no symlink-following exec 9> truncation).
        self.assertIn("secure_lock_open 9 /run/lock/rmd-panel-install.lock",
                      installer)
        self.assertIn("RMD_PANEL_LOCK_HELD=1", installer)
        self.assertIn("RMD_PANEL_LOCK_HELD=1", rmd)

    def test_legacy_lock_shared(self):
        for rel in ("scripts/install.sh", "scripts/install-offline.sh",
                    "scripts/update.sh", "scripts/uninstall.sh",
                    "scripts/migrate-from-v1.sh", "scripts/restore.sh",
                    "offline-bundle/scripts/restore.sh",
                    "offline-bundle/scripts/uninstall.sh"):
            self.assertIn("whiteprivatedns-install.lock", read(rel), rel)

    def test_node_lock_per_instance(self):
        node = read("scripts/install-rmd-node.sh")
        self.assertIn('rmd-node-${lock_name}.lock', node)
        self.assertNotIn("rmd-node-installer.lock", node)
        self.assertNotIn("__UNIT__.update.lock", node)
        self.assertIn('secure_lock_open 9 "/run/lock/rmd-node-__NAME__.lock"',
                      node)
        self.assertIn("RMD_NODE_LOCK_HELD=1", node)
        # Lorena's install entry point is unchanged.
        self.assertIn("install-rmd-node.sh", node)


class InstallerTxnTests(unittest.TestCase):
    def test_arm_before_stop_and_atomic_binary(self):
        text = read("scripts/install-rmd-panel.sh")
        arm = text.index("\narm_txn\n")
        stop = text.index('stop_verified "${SERVICE_NAME}"', arm)
        self.assertLess(arm, stop)
        self.assertIn('safe_copy "${TMP_BIN}" "${INSTALL_DIR}/rmd-panel" 0755', text)
        self.assertIn('atomic_replace "${UNIT_FILE}.new" "${UNIT_FILE}"', text)
        self.assertIn("TXN_BINARY_REPLACED=1", text)

    def test_manual_update_state_sync(self):
        text = read("scripts/install-rmd-panel.sh")
        self.assertIn("sync_update_state()", text)
        self.assertIn('"backup_dir":"%s"', text)
        self.assertIn("verify_prev_pin", text.split("sync_update_state()")[1][:2000])

    def test_helper_rollback_complete(self):
        text = read("scripts/install-rmd-panel.sh")
        helper = text.split("write_update_helper()")[1]
        for needle in ("backup_dir", "config.json", "rmd-panel.env",
                       "default-node.desired", "rmd-panel.unit.prev",
                       "panel_health_check", "api/v2/version",
                       ".update-operation.json"):
            self.assertIn(needle, helper, needle)


class InstallDeadlineTests(unittest.TestCase):
    def test_shared_deadline_no_health_ok_true(self):
        for rel in ("scripts/install.sh", "scripts/install-offline.sh"):
            text = read(rel)
            self.assertIn("HEALTH_DEADLINE", text, rel)
            # HEALTH_OK may only turn true after identity probes.
            self.assertLess(text.index("api/v2/version"),
                            text.index("HEALTH_OK=true"), rel)
            self.assertNotIn("for _ in $(seq 1 40)", text, rel)
            self.assertIn("api/v2/version", text, rel)


class RestoreLayoutTests(unittest.TestCase):
    def test_both_layouts_require_explicit_choice(self):
        for rel in ("scripts/restore.sh",
                    "offline-bundle/scripts/restore.sh"):
            text = read(rel)
            self.assertIn("rmd_exists and legacy_exists", text, rel)
            self.assertIn("pass --rmd-panel or --legacy", text, rel)
            self.assertIn("Nothing was changed", text, rel)

    def test_both_flags_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = pathlib.Path(tmp)
            src = base / "src"
            src.mkdir()
            (src / "config.json").write_text("{}\n")
            (src / "data.db").write_bytes(b"db")
            (src / "master.key").write_bytes(b"key")
            archive = base / "backup.tar.gz"
            subprocess.run(
                ["tar", "-czf", str(archive), "-C", str(src),
                 "config.json", "data.db", "master.key"],
                check=True)
            proc = subprocess.run(
                ["bash", str(ROOT / "scripts/restore.sh"), str(archive),
                 "--rmd-panel", "--legacy", "--yes"],
                capture_output=True, text=True, timeout=30)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("only one of --rmd-panel and --legacy",
                          proc.stderr + proc.stdout)


class UninstallHelperTests(unittest.TestCase):
    def test_rmd_uninstall_removes_root_helper(self):
        text = read("scripts/rmd.sh")
        uninstall = text.split("\nuninstall() {")[1].split("\n}\n")[0]
        for needle in ("rmd-panel-update.path", "rmd-panel-update.service",
                       "apply-update.sh", ".update-request.json",
                       ".update-operation.json"):
            self.assertIn(needle, uninstall, needle)


class MigrateArchiveTests(unittest.TestCase):
    def test_archive_failure_restarts_and_covers_deletion_set(self):
        text = read("scripts/migrate-from-v1.sh")
        self.assertIn("WAS_ACTIVE=1", text)
        self.assertIn("systemctl start hyperdns", text)
        self.assertIn('rm -f "$ARCHIVE"', text)
        for needle in ("/opt/hyperdns", "/etc/hyperdns",
                       "/var/log/hyperdns", "hyperdns.service",
                       "resolved.conf.d"):
            self.assertIn(needle, text, needle)
        # Active trace stops migration before install.
        self.assertRegex(text, re.compile(
            r"trace.*\n.*exit 1|exit 1.*trace", re.S))


if __name__ == "__main__":
    unittest.main()
