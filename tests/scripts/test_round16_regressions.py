#!/usr/bin/env python3
"""Round 16 regressions: installer/node/update/backup audit.

1. reserved instance paths for node data_dir/join_code_file
2. fresh-install marker preserves a complete data set
3. panel installer operation guard fails closed
4. rmd backup/port/domain rollback traps
5. corrupt staged meta parked (Go) + update unit timeout
6. symlinked legacy root refused everywhere
7. v1 migration pre-deletion gate
8. restore syncs the root .prev pin
9. restore early journal + pre-swap auto-recovery
10. ACME persistence (Go)
11. bounded state reads (Go)
12. applied_at=0 grace cap (Go)
13. config-apply failure keeps corrective update (Go)
14. corrupt/future update guard (Go)
15. custom log/credential/TLS containment (Go + installer)
16. resource preflight warns on existing-instance reinstall
17. stale panel temps/rescue snapshots swept under lock
"""
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_rmd_node_installer import (  # noqa: E402
    IP1, InstallerTestCase)

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts"


def read(name):
    return (SCRIPTS / name).read_text(encoding="utf-8")


def extract_function(text, name):
    start = text.index(f"\n{name}() {{") + 1
    end = text.index("\n}\n", start) + 3
    return text[start:end]


def bash(script, timeout=30, env=None):
    full = dict(os.environ)
    full.update(env or {})
    return subprocess.run(["bash", "-c", script], capture_output=True,
                          text=True, timeout=timeout, env=full)


class NodeRound16Test(InstallerTestCase):
    def inst(self, name="node1"):
        return self.srv.root / f"opt/rmd-node-{name}"

    def test_reserved_data_dir_refused_on_reinstall(self):
        resp = self.install("node1", IP1)
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        cfg_path = self.inst() / "node.json"
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
        key_before = (self.inst() / "certs/node.key").read_bytes() \
            if (self.inst() / "certs/node.key").exists() else None
        for bad in ("certs", "backups", "bin", "data/panels"):
            cfg["data_dir"] = bad
            cfg_path.write_text(json.dumps(cfg), encoding="utf-8")
            resp = self.install("node1", IP1)
            self.assertNotEqual(resp.returncode, 0,
                                f"data_dir={bad} accepted")
        if key_before is not None:
            self.assertEqual(
                (self.inst() / "certs/node.key").read_bytes(), key_before)

    def test_update_unit_timeout_covers_reinstall_worst_case(self):
        resp = self.install("node1", IP1)
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        unit = (self.srv.root /
                "etc/systemd/system/rmd-node-node1-update.service"
                ).read_text(encoding="utf-8")
        self.assertIn("TimeoutStartSec=2400s", unit)

    def test_resource_preflight_warns_for_existing_instance(self):
        text = read("install-rmd-node.sh")
        fn = extract_function(text, "preflight_existing_instance")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "opt/rmd-node-node1").mkdir(parents=True)
            script = (
                f'ROOT="{tmp}"; NAME=node1\n{fn}\n'
                'preflight_existing_instance && echo existing\n'
                'NAME=ghost\n'
                'preflight_existing_instance || echo fresh\n')
            resp = bash(script)
            self.assertIn("fresh", resp.stdout)
            self.assertNotIn("existing", resp.stdout)
            (root / "opt/rmd-node-node1/.rmd-node-instance").write_text(
                "x", encoding="utf-8")
            resp = bash(script)
            self.assertIn("existing", resp.stdout)
        # Low resources die only for fresh installs.
        self.assertIn("preflight_existing_instance; then", text)
        self.assertIn("نصب مجدد نمونهٔ موجود است ادامه می‌دهیم", text)


class PanelRound16Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = read("install-rmd-panel.sh")

    def test_guard_fails_closed(self):
        # No swallowed lock failure, no unlocked fallback.
        self.assertNotIn(
            "with_operation_guard_lock "
            "_acquire_shell_operation_guard_locked || true", self.text)
        self.assertIn("acquire_shell_operation_guard \\\n"
                      "        || die", self.text)
        fn = extract_function(self.text, "acquire_shell_operation_guard")
        with tempfile.TemporaryDirectory() as tmp:
            script = f'''
INSTALL_DIR="{tmp}"
OPERATION_GUARD_ACQUIRED=0
OPERATION_GUARD_SNAPSHOT=""
OPERATION_GUARD_SNAP_FILE=""
with_operation_guard_lock() {{ return 1; }}
{fn}
if acquire_shell_operation_guard; then echo CONTINUED; else echo REFUSED; fi
'''
            resp = bash(script)
            self.assertIn("REFUSED", resp.stdout, resp.stdout + resp.stderr)
            self.assertNotIn("CONTINUED", resp.stdout)

    def test_fresh_marker_preserves_complete_data(self):
        self.assertIn("_marker_complete=1", self.text)
        self.assertIn("داده پاک نمی‌شود", self.text)
        # Complete-data branch comes before cleanup.
        self.assertLess(self.text.index("_marker_complete"),
                        self.text.index("cleanup_fresh_install\n",
                                        self.text.index("_marker_complete")))

    def test_sweep_stale_temps_keeps_newest_rescue(self):
        fn = extract_function(self.text, "sweep_stale_panel_temps")
        with tempfile.TemporaryDirectory() as tmp:
            install = Path(tmp) / "install"
            env_dir = Path(tmp) / "etc"
            (install / "backups").mkdir(parents=True)
            env_dir.mkdir()
            (install / ".safe-write.abc123").write_text("x")
            (install / ".update-state.abc123").write_text("x")
            (install / ".update-state.json").write_text("{}")
            old_rescue = env_dir / ".pre-rollback.old111"
            new_rescue = env_dir / ".pre-rollback.new222"
            old_rescue.mkdir()
            new_rescue.mkdir()
            old_time = time.time() - 8 * 86400
            os.utime(old_rescue, (old_time, old_time))
            for i in range(5):
                d = install / "backups" / f"pre-update-2026010{i}"
                d.mkdir()
                os.utime(d, (time.time() + i, time.time() + i))
            script = f'''
INSTALL_DIR="{install}"
ENV_DIR="{env_dir}"
warn() {{ echo "WARN: $1"; }}
{fn}
sweep_stale_panel_temps
'''
            resp = bash(script)
            self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
            self.assertFalse((install / ".safe-write.abc123").exists())
            self.assertFalse((install / ".update-state.abc123").exists())
            self.assertTrue((install / ".update-state.json").exists())
            self.assertFalse(old_rescue.exists())
            self.assertTrue(new_rescue.exists())
            kept = sorted(p.name for p in
                          (install / "backups").glob("pre-update-*"))
            self.assertEqual(len(kept), 3, kept)


class RmdRound16Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = read("rmd.sh")

    def test_all_three_operations_arm_traps(self):
        for needle in ("rmd_txn_arm rmd_backup_rollback",
                       "rmd_txn_arm rmd_port_rollback",
                       "rmd_txn_arm rmd_domain_txn_rollback",
                       "trap 'rmd_txn_signal INT' INT",
                       "trap 'rmd_txn_signal TERM' TERM"):
            self.assertIn(needle, self.text)

    def test_backup_interrupt_restarts_panel_and_drops_partial(self):
        parts = []
        for name in ("rmd_txn_arm", "rmd_txn_disarm", "rmd_txn_signal",
                     "rmd_backup_rollback", "backup"):
            parts.append(extract_function(self.text, name))
        with tempfile.TemporaryDirectory() as tmp:
            panel = Path(tmp) / "panel"
            panel.mkdir()
            for name in ("config.json", "data.db", "master.key"):
                (panel / name).write_text("x", encoding="utf-8")
            bindir = Path(tmp) / "bin"
            bindir.mkdir()
            log = Path(tmp) / "systemctl.log"
            (bindir / "systemctl").write_text(
                f'#!/bin/sh\necho "$@" >> "{log}"\n'
                'if [ "$1" = "is-active" ]; then\n'
                f'  [ -f "{tmp}/stopped" ] && exit 1 || exit 0\n'
                'fi\n'
                f'if [ "$1" = "stop" ]; then touch "{tmp}/stopped"; fi\n'
                f'if [ "$1" = "start" ]; then rm -f "{tmp}/stopped"; fi\n'
                'exit 0\n', encoding="utf-8")
            (bindir / "tar").write_text(
                '#!/bin/sh\nkill -INT $PPID\nsleep 2\n',
                encoding="utf-8")
            for stub in ("systemctl", "tar"):
                (bindir / stub).chmod(0o755)
            script = f'''
PATH="{bindir}:$PATH"
PANEL_DIR="{panel}"
RMD_TXN_FN=""; RMD_TXN_RUNNING=0
acquire_cli_lock() {{ :; }}
{chr(10).join(parts)}
backup
'''
            resp = bash(script, timeout=30)
            self.assertEqual(resp.returncode, 130,
                             resp.stdout + resp.stderr)
            self.assertFalse((Path(tmp) / "stopped").exists(),
                             "panel left stopped after interrupt")
            leftovers = list((panel / "backups").glob("rmd-backup-*"))
            self.assertEqual(leftovers, [], "partial archive left behind")


class LegacyRound16Test(unittest.TestCase):
    def test_symlinked_root_refused(self):
        for name in ("install.sh", "install-offline.sh", "uninstall.sh"):
            text = read(name)
            self.assertIn('if [ -L "${INSTALL_DIR}" ]', text, name)
            self.assertIn("target data was NOT touched", text, name)
        migrate = read("migrate-from-v1.sh")
        self.assertIn("migrate_preflight_gate", migrate)
        self.assertIn("/opt/hyperdns /etc/hyperdns", migrate)

    def test_migration_gate_destination_and_port(self):
        text = read("migrate-from-v1.sh")
        parts = []
        for name in ("migrate_gate_fail", "migrate_validate_domain",
                     "migrate_preflight_gate", "legacy_exe_path"):
            parts.append(extract_function(text, name))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "root"
            (root / "opt/hyperdns").mkdir(parents=True)
            bindir = Path(tmp) / "bin"
            bindir.mkdir()
            (bindir / "systemctl").write_text(
                "#!/bin/sh\nexit 1\n", encoding="utf-8")
            (bindir / "ss").write_text(
                "#!/bin/sh\nexit 0\n", encoding="utf-8")
            for stub in ("systemctl", "ss"):
                (bindir / stub).chmod(0o755)
            base = f'''
PATH="{bindir}:$PATH"
RED=""; NC=""; GREEN=""; YELLOW=""
say() {{ printf "%s\\n" "$1"; }}
ok() {{ echo "OK: $1"; }}
warn() {{ echo "WARN: $1"; }}
MIGRATE_PREFIX="{root}"
{chr(10).join(parts)}
migrate_preflight_gate
'''
            resp = bash(base)
            self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
            # Destination conflict: existing v2 data.
            dest = root / "opt/whiteprivatedns"
            dest.mkdir(parents=True)
            (dest / "data.db").write_text("x")
            resp = bash(base)
            self.assertNotEqual(resp.returncode, 0)
            self.assertIn("already exists", resp.stdout)
            shutil.rmtree(dest)
            # Symlinked legacy root.
            shutil.rmtree(root / "opt/hyperdns")
            (root / "elsewhere").mkdir()
            (root / "opt/hyperdns").symlink_to(root / "elsewhere")
            resp = bash(base)
            self.assertNotEqual(resp.returncode, 0)
            self.assertIn("symlink", resp.stdout)
            (root / "opt/hyperdns").unlink()
            (root / "opt/hyperdns").mkdir()
            # Foreign port holder (pid 1 exe is not legacy).
            (bindir / "ss").write_text(
                '#!/bin/sh\necho \'tcp LISTEN 0 4096 0.0.0.0:443 '
                '0.0.0.0:* users:(("nginx",pid=1,fd=6))\'\n',
                encoding="utf-8")
            (bindir / "ss").chmod(0o755)
            resp = bash(base)
            self.assertNotEqual(resp.returncode, 0)
            self.assertIn("port 443", resp.stdout)
            # Invalid env domain fails before deletion.
            (bindir / "ss").write_text("#!/bin/sh\nexit 0\n",
                                       encoding="utf-8")
            (bindir / "ss").chmod(0o755)
            resp = bash(base, env={"WHITEPRIVATEDNS_DOMAIN":
                                   "dns.example.com"})
            self.assertNotEqual(resp.returncode, 0)
            self.assertIn("WHITEPRIVATEDNS_DOMAIN", resp.stdout)


class RestoreRound16Test(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.target = self.root / "target"
        self.target.mkdir()
        for name, value in {"data.db": b"old-db",
                            "master.key": b"old-key",
                            "config.json": b"{}"}.items():
            (self.target / name).write_bytes(value)
        self.archive = self.root / "backup.tar.gz"
        self.pin = self.root / "etc/rmd-panel.prev.pin"

    def archive_with(self, values):
        with tarfile.open(self.archive, "w:gz") as out:
            for name, value in values.items():
                entry = tarfile.TarInfo(name)
                entry.size = len(value)
                out.addfile(entry, io.BytesIO(value))

    def run_restore(self):
        env = dict(os.environ)
        env["RMD_RESTORE_PREV_PIN_FILE"] = str(self.pin)
        return subprocess.run(
            ["bash", str(SCRIPTS / "restore.sh"), str(self.archive),
             "--data-dir", str(self.target), "--yes"],
            capture_output=True, text=True, env=env)

    def test_pin_synced_to_restored_prev(self):
        prev = b"\x7fELF" + b"prev-binary"
        sha = hashlib.sha256(prev).hexdigest()
        state = json.dumps({"previous_version": "1.0.56",
                            "previous_sha256": sha}).encode()
        self.archive_with({"data.db": b"new-db",
                           "master.key": b"new-key",
                           "rmd-panel.prev": prev,
                           ".update-state.json": state})
        self.pin.parent.mkdir(parents=True)
        self.pin.write_text("0" * 64 + " 1.0.1\n", encoding="utf-8")
        resp = self.run_restore()
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        self.assertEqual(self.pin.read_text(encoding="utf-8").strip(),
                         f"{sha} 1.0.56")
        self.assertEqual(self.pin.stat().st_mode & 0o777, 0o600)

    def test_pin_removed_when_no_prev_restored(self):
        self.archive_with({"data.db": b"new-db",
                           "master.key": b"new-key"})
        self.pin.parent.mkdir(parents=True)
        self.pin.write_text("0" * 64 + " 1.0.1\n", encoding="utf-8")
        resp = self.run_restore()
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        self.assertFalse(self.pin.exists())

    def test_pre_swap_journal_auto_recovery(self):
        self.archive_with({"data.db": b"new-db",
                           "master.key": b"new-key"})
        incomplete = self.root / "whiteprivatedns-before-restore-x.tar.gz"
        incomplete.write_bytes(b"partial")
        journal = self.root / ".target-restore-journal.json"
        journal.write_text(json.dumps({
            "target": str(self.target), "phase": "backup",
            "pre_restore_backup": str(incomplete),
            "backup_complete": False, "was_active": False,
            "prev_mask": "", "moved": [], "installed": [],
            "removed": []}), encoding="utf-8")
        resp = self.run_restore()
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        self.assertFalse(incomplete.exists())
        self.assertFalse(journal.exists())
        self.assertEqual((self.target / "data.db").read_bytes(), b"new-db")

    def test_swap_journal_still_needs_human(self):
        self.archive_with({"data.db": b"new-db",
                           "master.key": b"new-key"})
        journal = self.root / ".target-restore-journal.json"
        journal.write_text(json.dumps({
            "target": str(self.target), "phase": "swap",
            "moved": ["data.db"], "installed": [],
            "removed": []}), encoding="utf-8")
        resp = self.run_restore()
        self.assertNotEqual(resp.returncode, 0)
        self.assertEqual((self.target / "data.db").read_bytes(), b"old-db")


class OfflineSyncRound16Test(unittest.TestCase):
    def test_offline_bundle_in_sync(self):
        pairs = [("scripts/install-offline.sh", "offline-bundle/install.sh"),
                 ("scripts/migrate-from-v1.sh",
                  "offline-bundle/migrate-from-v1.sh"),
                 ("scripts/restore.sh",
                  "offline-bundle/scripts/restore.sh"),
                 ("scripts/uninstall.sh",
                  "offline-bundle/scripts/uninstall.sh"),
                 ("scripts/ssl_issue.sh",
                  "offline-bundle/scripts/ssl_issue.sh")]
        for canonical, bundled in pairs:
            self.assertEqual((ROOT / canonical).read_bytes(),
                             (ROOT / bundled).read_bytes(), canonical)


if __name__ == "__main__":
    unittest.main()
