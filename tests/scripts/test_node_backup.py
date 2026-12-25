#!/usr/bin/env python3
"""Node rollback-backup completeness tests.

A backup interrupted mid-snapshot (full disk, power cut) must
never be restored over the healthy config: snapshots are built in
a .tmp-$$ sibling, every copy is byte-validated, a COMPLETE
marker is written last, and restore refuses anything without it.
"""

import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "install-rmd-node.sh"
FUNCTIONS = ["fsync_path", "ensure_backups_dir",
             "backup_copy_validated", "backup_begin",
             "backup_finish", "snapshot_backup_file",
             "restore_backup_file", "stop_verified",
             "restore_existing_backup"]


def extract(name):
    text = SCRIPT.read_text(encoding="utf-8")
    start = text.index(f"{name}() {{")
    end = text.index("\n}\n", start) + 3
    return text[start:end]


class NodeBackupTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="rmd-node-backup-")
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.inst = self.base / "opt/rmd-node-node1"
        (self.inst / "bin").mkdir(parents=True)
        (self.inst / "certs").mkdir()
        (self.inst / "backups").mkdir()
        (self.inst / "node.json").write_text('{"healthy":true}\n')
        (self.inst / "bin/rmd-node").write_text("current-binary\n")
        (self.inst / "certs/node.crt").write_text("current-cert\n")
        (self.inst / "certs/node.key").write_text("current-key\n")
        etc = self.base / "etc/rmd-node-node1"
        etc.mkdir(parents=True)
        systemd = self.base / "etc/systemd/system"
        systemd.mkdir(parents=True)
        self.backup = self.inst / "backups/pre-update-test"
        harness = self.base / "harness.sh"
        harness.write_text(
            "#!/bin/bash\nset -u\n"
            'warn() { echo "warn: $*" >&2; }\n'
            'die() { echo "die: $*" >&2; exit 1; }\n'
            "systemctl() { return 0; }\n"
            "load_panels() { return 0; }\n"
            f'INST_DIR="{self.inst}"\n'
            f'INST_DIR_REAL="{self.inst}"\n'
            f'INST_CONFIG="{self.inst}/node.json"\n'
            f'INST_MANIFEST="{self.inst}/.rmd-node-instance"\n'
            f'INST_KEEP_DATA_FILE="{self.inst}/.rmd-node-keep-data"\n'
            f'INST_ETC="{etc}"\n'
            f'INST_ENV_FILE="{etc}/node.env"\n'
            f'INST_CERT_FILE="{self.inst}/certs/node.crt"\n'
            f'INST_KEY_FILE="{self.inst}/certs/node.key"\n'
            'INST_USER="root"\nINST_UNIT="rmd-node-node1.service"\n'
            'INST_UPDATE_UNIT="rmd-node-node1-update.service"\n'
            'INST_UPDATE_PATH_UNIT="rmd-node-node1-update.path"\n'
            f'INST_UNIT_FILE="{systemd}/rmd-node-node1.service"\n'
            f'INST_UPDATE_UNIT_FILE="{systemd}/rmd-node-node1-update.service"\n'
            f'INST_UPDATE_PATH_FILE="{systemd}/rmd-node-node1-update.path"\n'
            f'INST_UPDATE_HELPER="{etc}/apply-staged-update.sh"\n'
            'TARGET_PANEL_NAME=""\n'
            + "".join(extract(name) for name in FUNCTIONS)
            + 'eval "$1"\n')
        self.harness = harness

    def run_bash(self, snippet):
        return subprocess.run(["bash", str(self.harness), snippet],
                              capture_output=True, text=True, timeout=30)

    def test_incomplete_backup_is_never_restored(self):
        # Snapshot interrupted after copying a (stale) config: no
        # COMPLETE marker, restore must leave the healthy config.
        self.backup.mkdir()
        (self.backup / "node.json").write_text('{"stale":true}\n')
        proc = self.run_bash(f'restore_existing_backup "{self.backup}"')
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual((self.inst / "node.json").read_text(),
                         '{"healthy":true}\n')

    def test_snapshot_appears_only_when_complete(self):
        proc = self.run_bash(
            f'backup_begin "{self.backup}"\n'
            f'backup_copy_validated "{self.inst}/node.json" '
            '"${BACKUP_TMP_DIR}/node.json" 0600\n'
            f'test ! -e "{self.backup}"\n'
            f'backup_finish "{self.backup}"\n'
            f'test -f "{self.backup}/COMPLETE"\n')
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual((self.backup / "node.json").read_text(),
                         '{"healthy":true}\n')

    def test_complete_backup_restores_config_and_cert_pair(self):
        proc = self.run_bash(
            f'backup_begin "{self.backup}"\n'
            f'backup_copy_validated "{self.inst}/node.json" '
            '"${BACKUP_TMP_DIR}/node.json" 0600\n'
            'snapshot_backup_file "${BACKUP_TMP_DIR}" node-crt '
            f'"{self.inst}/certs/node.crt"\n'
            'snapshot_backup_file "${BACKUP_TMP_DIR}" node-key '
            f'"{self.inst}/certs/node.key"\n'
            f'backup_finish "{self.backup}"\n')
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        # Operation then changes config and regenerates the pair.
        (self.inst / "node.json").write_text('{"broken":true}\n')
        (self.inst / "certs/node.crt").write_text("new-cert\n")
        (self.inst / "certs/node.key").write_text("new-key\n")
        proc = self.run_bash(f'restore_existing_backup "{self.backup}"')
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual((self.inst / "node.json").read_text(),
                         '{"healthy":true}\n')
        self.assertEqual((self.inst / "certs/node.crt").read_text(),
                         "current-cert\n")
        self.assertEqual((self.inst / "certs/node.key").read_text(),
                         "current-key\n")

    def test_validated_copy_fails_on_missing_source(self):
        proc = self.run_bash(
            f'backup_copy_validated "{self.base}/missing" '
            f'"{self.base}/out" 0600')
        self.assertNotEqual(proc.returncode, 0)
        self.assertFalse((self.base / "out").exists())

    def test_path_unit_has_pathexists_for_power_cut(self):
        text = SCRIPT.read_text(encoding="utf-8")
        # Round 10: watcher paths follow the REAL data_dir
        # (custom data_dir included), not a hardcoded
        # <instance>/data.
        self.assertIn("PathExists=$(systemd_escape_path \"${meta_real}\")", text)
        self.assertIn("PathChanged=$(systemd_escape_path \"${meta_real}\")", text)
        self.assertIn('meta_real="${data_dir_real}/update-staged.json"',
                      text)


if __name__ == "__main__":
    unittest.main()
