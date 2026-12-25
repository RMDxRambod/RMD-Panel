"""Round 8 regressions (bugs 1,2,4,5,6,7,8,9).

Behavioral: restore round-trip with WAL/SHM/version/sidecars,
stale-sidecar removal, invalid sidecar rejection.
Contracts: offline-bundle sync + workflow cmp, migrate
pre-deletion proof, uninstall ordering, rollback .prev
preservation, pinned-tag CLI fetch, disk-before-stop.
Go bugs 3/10 live in internal/nodeagent/round8_test.go.
"""
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
RESTORE = ROOT / "scripts" / "restore.sh"


def read(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


class OfflineSyncTests(unittest.TestCase):
    def test_bundle_copies_identical(self):
        for canonical, bundle in (
                ("scripts/install-offline.sh", "offline-bundle/install.sh"),
                ("scripts/migrate-from-v1.sh",
                 "offline-bundle/migrate-from-v1.sh"),
                ("scripts/restore.sh", "offline-bundle/scripts/restore.sh"),
                ("scripts/uninstall.sh",
                 "offline-bundle/scripts/uninstall.sh")):
            self.assertEqual((ROOT / canonical).read_bytes(),
                             (ROOT / bundle).read_bytes(), bundle)

    def test_workflows_cmp_both_pairs(self):
        for rel in (".github/workflows/ci.yml",
                    ".github/workflows/release.yml"):
            text = read(rel)
            self.assertIn(
                "cmp scripts/install-offline.sh offline-bundle/install.sh",
                text, rel)
            self.assertIn(
                "cmp scripts/migrate-from-v1.sh "
                "offline-bundle/migrate-from-v1.sh", text, rel)


@unittest.skipUnless(os.name == "posix", "POSIX restore semantics")
class RestoreRoundTripTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.target = self.root / "target"
        self.target.mkdir()
        self.archive = self.root / "backup.tar.gz"

    def write_archive(self, values):
        with tarfile.open(self.archive, "w:gz") as out:
            for name, value in values.items():
                entry = tarfile.TarInfo(name)
                entry.size = len(value)
                out.addfile(entry, io.BytesIO(value))

    def run_restore(self, *flags):
        return subprocess.run(
            ["bash", str(RESTORE), str(self.archive),
             "--data-dir", str(self.target), "--yes", *flags],
            capture_output=True, text=True, timeout=60)

    def full_backup(self):
        prev = b"\x7fELF" + b"\x00" * 16 + b"prev-binary"
        values = {
            "config.json": b'{"new":true}',
            "data.db": b"new-db",
            "data.db-wal": b"\x37\x7f\x06\x82" + b"wal-bytes",
            "data.db-shm": b"shm-bytes",
            "master.key": b"new-key",
            "version.json": b'{"version":"1.0.49","channel":"",'
                            b'"codename":"RMD PANEL"}',
            "admin-path.txt": b"0123456789abcdef\n",
            "default-node.desired": b"off\n",
            "rmd-panel.prev": prev,
            ".update-state.json": json.dumps({
                "previous_version": "v1.0.48",
                "previous_sha256": hashlib.sha256(prev).hexdigest(),
            }).encode(),
            "certs/new.crt": b"new-cert",
        }
        return values

    def seed_target(self):
        old = {
            "config.json": b'{"old":true}', "data.db": b"old-db",
            "data.db-wal": b"\x37\x7f\x06\x82old-wal",
            "data.db-shm": b"old-shm", "master.key": b"old-key",
            "version.json": b'{"version":"1.0.40"}',
            "admin-path.txt": b"fedcba9876543210\n",
            ".update-state.json": b'{"previous_sha256":"' + b"0" * 64 + b'"}',
            "default-node.desired": b"on\n",
            "rmd-panel.prev": b"\x7fELF" + b"\x00" * 16 + b"old-prev",
            "certs/old.crt": b"old-cert",
        }
        for name, value in old.items():
            path = self.target / name
            path.parent.mkdir(exist_ok=True)
            path.write_bytes(value)
        return old

    def test_uninstall_backup_round_trip(self):
        old = self.seed_target()
        values = self.full_backup()
        self.write_archive(values)
        result = self.run_restore()
        self.assertEqual(result.returncode, 0, result.stderr)
        for name, value in values.items():
            self.assertEqual((self.target / name).read_bytes(), value, name)
        self.assertEqual(
            (self.target / "rmd-panel.prev").stat().st_mode & 0o777, 0o755)
        for name in ("data.db-wal", "version.json", "admin-path.txt"):
            self.assertEqual(
                (self.target / name).stat().st_mode & 0o777, 0o600, name)
        # Pre-restore backup holds the whole previous set,
        # sidecars included, and is itself restorable.
        backups = list(self.root.glob("whiteprivatedns-before-restore-*.tar.gz"))
        self.assertEqual(len(backups), 1)
        with tarfile.open(backups[0]) as backup:
            names = set(backup.getnames())
            for name in old:
                self.assertIn(name, names)
                self.assertEqual(backup.extractfile(name).read(), old[name])

    def test_stale_wal_and_sidecars_removed_when_absent(self):
        self.seed_target()
        self.write_archive({"data.db": b"new-db", "master.key": b"new-key"})
        result = self.run_restore()
        self.assertEqual(result.returncode, 0, result.stderr)
        for name in ("data.db-wal", "data.db-shm", "admin-path.txt",
                     ".update-state.json", "default-node.desired",
                     "rmd-panel.prev"):
            self.assertFalse((self.target / name).exists(), name)
        # version.json describes the installed binary: kept.
        self.assertEqual((self.target / "version.json").read_bytes(),
                         b'{"version":"1.0.40"}')

    def test_invalid_sidecars_rejected_before_change(self):
        self.seed_target()
        cases = [
            {"data.db-wal": b"not-a-wal"},
            {"version.json": b'{"version":"banana"}'},
            {"admin-path.txt": b"not-hex\n"},
            {"default-node.desired": b"maybe\n"},
            {"rmd-panel.prev": b"not-elf"},
            {".update-state.json": b'{"previous_sha256":"' + b"a" * 64 + b'"}'},
        ]
        for extra in cases:
            with self.subTest(extra=list(extra)):
                values = {"data.db": b"new-db", "master.key": b"new-key"}
                values.update(extra)
                self.write_archive(values)
                result = self.run_restore("--check")
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual((self.target / "data.db").read_bytes(),
                                 b"old-db")


class MigrateProofTests(unittest.TestCase):
    def test_proof_before_deletion(self):
        text = read("scripts/migrate-from-v1.sh")
        for needle in ("MIGRATE_ARCH", "ELF_MACHINE", "version.json",
                       "SHA256SUMS.txt missing", "binary checksum verified",
                       "nothing was touched"):
            self.assertIn(needle, text, needle)
        # Proof block sits before footprint/confirmation/deletion.
        self.assertLess(text.index("binary checksum verified"),
                        text.index("Detecting the old install"))
        self.assertLess(text.index("binary checksum verified"),
                        text.index("rm -rf /opt/hyperdns"))
        # Disk + mktemp before stopping hyperdns for the archive.
        archive = text.split('step "2/8"')[1]
        self.assertLess(archive.index("NEED_KB"),
                        archive.index("systemctl stop hyperdns"))
        self.assertLess(archive.index("mktemp"),
                        archive.index("systemctl stop hyperdns"))


class UninstallOrderTests(unittest.TestCase):
    def test_archive_before_stop_and_removal(self):
        text = read("scripts/uninstall.sh")
        self.assertNotIn("Nothing has been deleted yet", text)
        self.assertLess(text.index("mktemp \"/root/whiteprivatedns-backup-"),
                        text.index("stop_service_verified; then"))
        self.assertLess(text.index("[1/7] Archiving"),
                        text.index("[3/7] Removing the systemd"))
        self.assertIn("NEED_KB", text)
        self.assertLess(text.index("NEED_KB"),
                        text.index("stop_service_verified; then"))
        self.assertIn("service was restarted", text)
        for member in ("data.db-wal", "version.json", "admin-path.txt",
                       ".update-state.json", "default-node.desired",
                       "rmd-panel.prev"):
            self.assertIn(member, text, member)


class RollbackPrevTests(unittest.TestCase):
    def test_panel_rollback_copies_and_syncs_state(self):
        text = read("scripts/install-rmd-panel.sh")
        rollback = text.split("rollback_previous_panel() {")[1] \
            .split("\n}\n")[0]
        # Round 9: validated copy via mktemp+rename (safe_copy),
        # never a predictable staging name in the service dir.
        self.assertIn('safe_copy "${INSTALL_DIR}/rmd-panel.prev"', rollback)
        self.assertNotIn('atomic_replace "${INSTALL_DIR}/rmd-panel.prev"',
                         rollback)
        self.assertIn("SYNC_TARGET_VERSION", rollback)
        self.assertIn("sync_update_state", rollback)
        # Helper rollback syncs state too, .prev preserved by copy.
        helper = text.split("write_update_helper()")[1]
        self.assertIn('cp -f "${prev}" "${staged}"', helper)
        self.assertIn("failed_version", helper.split("health \"${prev_version}\"")[1][:1200])

    def test_node_rollback_copies_prev(self):
        text = read("scripts/install-rmd-node.sh")
        self.assertNotIn('mv -f "${INST_DIR}/bin/rmd-node.prev"', text)
        self.assertIn('backup_copy_validated "${INST_DIR}/bin/rmd-node.prev"',
                      text)


class PinnedCliTests(unittest.TestCase):
    def test_no_latest_cli_fetch(self):
        for rel in ("scripts/install-rmd-panel.sh",
                    "scripts/install-rmd-node.sh", "scripts/rmd.sh"):
            text = read(rel)
            self.assertNotIn("releases/latest/download/rmd.sh", text, rel)
            self.assertNotIn("releases/latest/download/SHA256SUMS.txt",
                             text, rel)
        panel = read("scripts/install-rmd-panel.sh")
        self.assertIn('releases/download/${tag}', panel)
        node = read("scripts/install-rmd-node.sh")
        self.assertIn('releases/download/${tag}', node)
        rmd = read("scripts/rmd.sh")
        self.assertIn('releases/download/$tag', rmd)
        # One sums fetch in rmd update; CLI only after panel success.
        update = rmd.split("update_all() {")[1].split("\nuninstall()")[0]
        self.assertEqual(update.count("SHA256SUMS.txt\" -o"), 1)
        self.assertLess(update.index("install-rmd-panel.sh"),
                        update.index('"$base/rmd.sh"'))


class DiskBeforeStopTests(unittest.TestCase):
    def test_disk_checks_precede_stops(self):
        panel = read("scripts/install-rmd-panel.sh")
        self.assertLess(panel.index("require_update_disk_space\n"),
                        panel.index('stop_verified "${SERVICE_NAME}"',
                                    panel.index("require_update_disk_space\n")))
        node = read("scripts/install-rmd-node.sh")
        self.assertIn("_need_kb", node)
        self.assertLess(node.index("_need_kb=65536"),
                        node.index('backup_begin "${backup_dir}"',
                                   node.index("_need_kb=65536")))
        restore = read("scripts/restore.sh")
        self.assertLess(restore.index("Not enough free disk space"),
                        restore.index("'systemctl', 'stop'"))
        self.assertIn("was restarted", restore)
        rmd = read("scripts/rmd.sh")
        backup = rmd.split("\nbackup() {")[1].split("\nupdate_all()")[0]
        self.assertLess(backup.index("need_kb=16384"),
                        backup.index("systemctl stop rmd-panel"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
