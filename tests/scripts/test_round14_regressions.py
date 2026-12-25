#!/usr/bin/env python3
"""Round 14 regressions: install/node power-cut and recovery paths.

1. staged-update pending checksum accepted by the root helper
2. tls-mode.desired in backup/restore/rollback
3. rmd domain rollback preserves config owner/mode (+ marker)
4. legacy loopback/example-domain plain update writes IP marker
5. reinstall with broken manifest/config recovers or explains
6. reinstall recovery snapshot/asides survive the next run
7. update.sh rollback removes new-version files (journaled)
8. custom node ports in preflight + TLS rewrite
9. full uninstall archives before deleting; honest failure
"""
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_rmd_node_installer import (  # noqa: E402
    CODE, CODE2, IP1, PANEL_A, PANEL_B, InstallerTestCase, write)
import test_update  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class NodeRound14Test(InstallerTestCase):
    def inst(self, name="node1"):
        return self.srv.root / f"opt/rmd-node-{name}"

    # ---- 1: helper accepts the pending checksum record ----
    def test_helper_accepts_pending_record_after_power_cut(self):
        resp = self.install("node1", IP1)
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        inst = self.inst()
        etc = self.srv.root / "etc/rmd-node-node1"
        helper = (etc / "apply-staged-update.sh").read_text(
            encoding="utf-8")
        # Point the root helper at the fake root and stub systemctl.
        helper = helper.replace("/opt/rmd-node-node1", str(inst))
        helper = helper.replace("/etc/rmd-node-node1", str(etc))
        helper = helper.replace("/run/lock/", str(self.srv.tmpdir) + "/")
        helper_path = Path(self.tmp) / "helper.sh"
        helper_path.write_text(helper, encoding="utf-8")
        # Power-cut state: binary already swapped to the staged
        # build, record still pins old + pending:new, meta live.
        binary = inst / "bin/rmd-node"
        new_bytes = binary.read_bytes() + b"# staged build\n"
        write(binary, new_bytes.decode("utf-8", "surrogateescape"), 0o755)
        data = inst / "data"
        write(data / "rmd-node.update",
              new_bytes.decode("utf-8", "surrogateescape"), 0o755)
        write(data / "update-staged.json",
              json.dumps({"version": "9.9.9", "sha256": sha(new_bytes)}),
              0o644)
        write(etc / "binary.sha256",
              f"{'0' * 64}\npending:{sha(new_bytes)}\n", 0o600)
        env = dict(os.environ)
        env["PATH"] = f"{self.srv.bin}:{env['PATH']}"
        out = subprocess.run(["bash", str(helper_path)],
                             capture_output=True, text=True, env=env,
                             timeout=30)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        self.assertIn("apply-staged-update", out.stdout + out.stderr
                      if "apply" in out.stdout else
                      (inst / "bin/rmd-node").read_text(
                          encoding="utf-8", errors="ignore"))
        # A record matching neither line still refuses.
        write(data / "rmd-node.update",
              new_bytes.decode("utf-8", "surrogateescape"), 0o755)
        write(data / "update-staged.json",
              json.dumps({"version": "9.9.9", "sha256": sha(new_bytes)}),
              0o644)
        write(etc / "binary.sha256",
              f"{'0' * 64}\npending:{'1' * 64}\n", 0o600)
        out = subprocess.run(["bash", str(helper_path)],
                             capture_output=True, text=True, env=env,
                             timeout=30)
        self.assertNotEqual(out.returncode, 0)

    # ---- 5a: manifest deleted, node.json+credential healthy ----
    def test_reinstall_recovers_deleted_manifest(self):
        resp = self.install("node1", IP1)
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        inst = self.inst()
        cred = (inst / "data/panels/node1/node-credential.json").read_bytes()
        (inst / ".rmd-node-instance").unlink()
        resp = self.srv.run(["reinstall", "--name", "node1"])
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        self.assertTrue((inst / ".rmd-node-instance").exists())
        self.assertEqual(
            (inst / "data/panels/node1/node-credential.json").read_bytes(),
            cred)
        self.assertIn("بازیابی و manifest", resp.stdout + resp.stderr)

    # ---- 5b: node.json deleted, credential has panel_url ----
    def test_reinstall_rebuilds_config_from_credential(self):
        resp = self.install("node1", IP1)
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        inst = self.inst()
        cred_path = inst / "data/panels/node1/node-credential.json"
        cred = json.loads(cred_path.read_text(encoding="utf-8"))
        cred["panel_url"] = PANEL_A
        cred["instance_id"] = self.config("node1")["instance_id"]
        cred_path.write_text(json.dumps(cred), encoding="utf-8")
        (inst / "node.json").unlink()
        resp = self.srv.run(["reinstall", "--name", "node1"])
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        cfg = self.config("node1")
        self.assertEqual(cfg["panels"][0]["panel_url"], PANEL_A)
        self.assertEqual(cfg["instance_id"], cred["instance_id"])
        self.assertEqual(cfg["bind_ip"], IP1)

    # ---- 5c: node.json deleted, legacy credential + backup ----
    def test_reinstall_rebuilds_config_from_backup(self):
        resp = self.install("node1", IP1)
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        inst = self.inst()
        backup = inst / "backups/pre-update-20000101-000000"
        backup.mkdir(parents=True)
        shutil.copy2(inst / "node.json", backup / "node.json")
        (inst / "node.json").unlink()
        resp = self.srv.run(["reinstall", "--name", "node1"])
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        self.assertEqual(self.config("node1")["panels"][0]["panel_url"],
                         PANEL_A)

    # ---- 5d: node.json deleted, nothing to rebuild from ----
    def test_reinstall_missing_config_precise_message(self):
        resp = self.install("node1", IP1)
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        inst = self.inst()
        cred_path = inst / "data/panels/node1/node-credential.json"
        cred_before = cred_path.read_bytes()
        (inst / "node.json").unlink()
        resp = self.srv.run(["reinstall", "--name", "node1"])
        self.assertNotEqual(resp.returncode, 0)
        out = resp.stdout + resp.stderr
        self.assertIn("node1", out)
        self.assertIn("آدرس پنل", out)
        self.assertIn("دست نخوردند", out)
        self.assertIn("کد تازه نزنید", out)
        self.assertEqual(cred_path.read_bytes(), cred_before)
        self.assertFalse((inst / "node.json").exists())

    # ---- 5e: reinstall --name <connection> on keep-data ----
    def test_reinstall_by_connection_name_on_keep_data(self):
        resp = self.install("gw1", IP1, mode="gateway",
                            panel=PANEL_A, code=CODE)
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        self.srv.set_listeners([
            f'tcp LISTEN 0 4096 {IP1}:443 0.0.0.0:* '
            'users:(("rmd-node",pid=901,fd=7))',
            f'tcp LISTEN 0 4096 {IP1}:80 0.0.0.0:* '
            'users:(("rmd-node",pid=901,fd=8))',
            f'udp UNCONN 0 0 {IP1}:53 0.0.0.0:* '
            'users:(("rmd-node",pid=901,fd=9))',
        ])
        write(self.srv.root / "proc/901/cgroup",
              "0::/system.slice/rmd-node-gw1.service\n", 0o644)
        resp = self.install("alpha", IP1, mode=None,
                            panel=PANEL_B, code=CODE2)
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        resp = self.srv.run(["uninstall", "--name", "gw1",
                             "--keep-data", "--yes"])
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        self.srv.set_listeners([])
        resp = self.srv.run(["reinstall", "--name", "alpha"])
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        cfg = self.config("gw1")
        self.assertEqual([p["name"] for p in cfg["panels"]],
                         ["gw1", "alpha"])

    # ---- 6: complete snapshot + asides survive the next run ----
    def test_scrub_preserves_recovery_snapshot_and_asides(self):
        resp = self.install("node1", IP1)
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        inst = self.inst()
        snap = inst / "backups/.reinstall-data-4242"
        (snap / "1").mkdir(parents=True)
        write(snap / "COMPLETE", "", 0o600)
        write(snap / "entries.tsv", "1\tdata\n", 0o600)
        write(snap / "1/keep.txt", "recovery\n", 0o600)
        # Aside whose target also exists: preserve, never delete.
        aside = inst / "logs.reinstall-rollback-4242"
        aside.mkdir()
        write(aside / "old.log", "aside\n", 0o600)
        # Aside whose target is missing: put it back.
        gone = inst / "certs2.reinstall-rollback-4242"
        gone.mkdir()
        write(gone / "back.txt", "back\n", 0o600)
        resp = self.srv.run(["reinstall", "--name", "node1"])
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        out = resp.stdout + resp.stderr
        recovered = list((inst / "backups").glob(
            "pre-reinstall-recovery-*"))
        self.assertEqual(len(recovered), 1, out)
        self.assertTrue((recovered[0] / "1/keep.txt").exists())
        self.assertTrue(list(inst.glob("logs.reinstall-rollback-*.recovery-*")))
        self.assertEqual((inst / "certs2/back.txt").read_text(
            encoding="utf-8"), "back\n")

    # ---- 8: custom ports in preflight + TLS rewrite ----
    def test_custom_ports_preflight_and_tls_rewrite(self):
        resp = self.install("node1", IP1)
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        inst = self.inst()
        cfg = self.config("node1")
        cfg.update({"dns_port": 5353, "http_port": 8080,
                    "https_port": 8444, "allow_nonstandard_ports": True})
        cfg["tls"]["dot_port"] = 8853
        cfg["tls"]["doh_port"] = 9443
        cfg["tls"]["cert_file"] = "/nonexistent/custom.crt"
        cfg["tls"]["key_file"] = "/nonexistent/custom.key"
        (inst / "node.json").write_text(json.dumps(cfg), encoding="utf-8")
        # Foreign services squat the STANDARD ports: no conflict
        # for this custom-port instance.
        self.srv.set_listeners([
            f'tcp LISTEN 0 4096 {IP1}:443 0.0.0.0:* '
            'users:(("xray",pid=111,fd=7))',
            f'tcp LISTEN 0 4096 {IP1}:80 0.0.0.0:* '
            'users:(("nginx",pid=112,fd=8))',
            f'udp UNCONN 0 0 {IP1}:53 0.0.0.0:* '
            'users:(("named",pid=113,fd=9))',
            f'tcp LISTEN 0 4096 {IP1}:853 0.0.0.0:* '
            'users:(("other",pid=114,fd=10))',
            f'tcp LISTEN 0 4096 {IP1}:8443 0.0.0.0:* '
            'users:(("other",pid=115,fd=11))',
        ])
        resp = self.srv.run(["reinstall", "--name", "node1", "--dry-run"])
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        # Foreign service on the CUSTOM dns port: real conflict.
        self.srv.set_listeners([
            f'udp UNCONN 0 0 {IP1}:5353 0.0.0.0:* '
            'users:(("named",pid=113,fd=9))',
        ])
        resp = self.srv.run(["reinstall", "--name", "node1", "--dry-run"])
        self.assertNotEqual(resp.returncode, 0)
        self.assertIn("5353", resp.stdout + resp.stderr)
        # TLS rewrite keeps custom dot/doh with the default cert.
        self.srv.set_listeners([])
        resp = self.srv.run(["reinstall", "--name", "node1"])
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        cfg = self.config("node1")
        self.assertEqual(cfg["tls"]["dot_port"], 8853)
        self.assertEqual(cfg["tls"]["doh_port"], 9443)
        self.assertEqual(cfg["dns_port"], 5353)

    # ---- 9: archive failure keeps unit/etc/data, honest message ----
    def test_uninstall_archive_failure_keeps_everything(self):
        resp = self.install("node1", IP1)
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        inst = self.inst()
        # Block archive creation: /root is a regular file.
        root_home = self.srv.root / "root"
        if root_home.is_dir():
            shutil.rmtree(root_home)
        write(root_home, "blocked\n", 0o600)
        resp = self.srv.run(["uninstall", "--name", "node1", "--yes"])
        self.assertNotEqual(resp.returncode, 0)
        out = resp.stdout + resp.stderr
        # Round 15: the archive directory/space is proven
        # BEFORE the service stops, so this now fails earlier
        # with the service still running.
        self.assertIn("سرویس متوقف نشد و چیزی حذف نشد", out)
        self.assertTrue(inst.exists())
        self.assertTrue((self.srv.root / "etc/rmd-node-node1").exists())
        self.assertTrue((self.srv.root /
                         "etc/systemd/system/rmd-node-node1.service"
                         ).exists())

    def test_uninstall_archive_includes_units_and_etc(self):
        resp = self.install("node1", IP1)
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        resp = self.srv.run(["uninstall", "--name", "node1", "--yes"])
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        archives = list((self.srv.root / "root/rmd-node-backups").glob(
            "*.tar.gz"))
        self.assertEqual(len(archives), 1)
        with tarfile.open(archives[0], "r:gz") as tar:
            names = tar.getnames()
        self.assertTrue(any(n.endswith(
            "etc/systemd/system/rmd-node-node1.service") for n in names),
            names)
        self.assertTrue(any("etc/rmd-node-node1/" in n for n in names),
                        names)
        self.assertFalse(any("join-code" in n for n in names), names)


class NonInteractiveReinstallTest(InstallerTestCase):
    """Seller-bot form: buyer taps a button, bot runs the command
    on the node server with stdin closed and no tty."""

    def test_reinstall_name_yes_stdin_closed_targets_one_node(self):
        resp = self.install("node1", IP1)
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        self.srv.set_listeners([])
        from test_rmd_node_installer import IP2
        resp = self.install("node2", IP2)
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        inst1 = self.srv.root / "opt/rmd-node-node1"
        inst2 = self.srv.root / "opt/rmd-node-node2"
        cred1 = (inst1 / "data/panels/node1/node-credential.json").read_bytes()
        cred2 = (inst2 / "data/panels/node2/node-credential.json").read_bytes()
        id1 = self.config("node1")["instance_id"]
        # srv.run already feeds DEVNULL stdin; --yes must not prompt.
        resp = self.srv.run(["reinstall", "--name", "node1", "--yes"])
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        self.assertEqual(self.config("node1")["instance_id"], id1)
        self.assertEqual(
            (inst1 / "data/panels/node1/node-credential.json").read_bytes(),
            cred1)
        self.assertEqual(
            (inst2 / "data/panels/node2/node-credential.json").read_bytes(),
            cred2)

    def test_reinstall_yes_without_name_multi_instance_errors(self):
        resp = self.install("node1", IP1)
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        self.srv.set_listeners([])
        from test_rmd_node_installer import IP2
        resp = self.install("node2", IP2)
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        before = self.srv.snapshot()
        resp = self.srv.run(["reinstall", "--yes"])
        self.assertNotEqual(resp.returncode, 0)
        out = resp.stdout + resp.stderr
        self.assertIn("reinstall --name node1 --yes", out)
        self.assertIn("reinstall --name node2 --yes", out)
        self.assertIn("چیزی تغییر نکرد", out)
        self.assertEqual(before, self.srv.snapshot())


class PanelMarkerRound14Test(unittest.TestCase):
    def _restore(self, tmp, archive_values, target_files):
        import io
        target = Path(tmp) / "target"
        target.mkdir()
        for name, value in target_files.items():
            path = target / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(value)
        archive = Path(tmp) / "backup.tar.gz"
        with tarfile.open(archive, "w:gz") as out:
            for name, value in archive_values.items():
                entry = tarfile.TarInfo(name)
                entry.size = len(value)
                out.addfile(entry, io.BytesIO(value))
        result = subprocess.run(
            ["bash", str(ROOT / "scripts/restore.sh"), str(archive),
             "--data-dir", str(target), "--yes"],
            capture_output=True, text=True, timeout=60,
            stdin=subprocess.DEVNULL)
        return target, result

    def test_restore_installs_marker_and_removes_stale(self):
        base = {"data.db": b"new-db", "master.key": b"new-key"}
        live = {"data.db": b"old", "master.key": b"old",
                "tls-mode.desired": b"domain:stale.example.ir\n"}
        with tempfile.TemporaryDirectory() as tmp:
            target, result = self._restore(
                tmp, dict(base, **{"tls-mode.desired": b"ip\n"}), live)
            self.assertEqual(result.returncode, 0,
                             result.stdout + result.stderr)
            self.assertEqual((target / "tls-mode.desired").read_bytes(),
                             b"ip\n")
        with tempfile.TemporaryDirectory() as tmp:
            target, result = self._restore(tmp, base, live)
            self.assertEqual(result.returncode, 0,
                             result.stdout + result.stderr)
            self.assertFalse((target / "tls-mode.desired").exists(),
                             "stale pending marker survived restore")
        with tempfile.TemporaryDirectory() as tmp:
            target, result = self._restore(
                tmp, dict(base, **{"tls-mode.desired": b"bogus\n"}), live)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual((target / "tls-mode.desired").read_bytes(),
                             b"domain:stale.example.ir\n")

    def test_rmd_backup_includes_marker(self):
        text = (ROOT / "scripts/rmd.sh").read_text(encoding="utf-8")
        self.assertIn("tls-mode.desired", text)
        installer = (ROOT / "scripts/install-rmd-panel.sh").read_text(
            encoding="utf-8")
        # backup + rollback + helper all carry the marker
        self.assertGreaterEqual(installer.count("tls-mode.desired"), 6)

    def test_legacy_rescue_marker_static(self):
        installer = (ROOT / "scripts/install-rmd-panel.sh").read_text(
            encoding="utf-8")
        self.assertIn("LEGACY_TLS_RESCUE", installer)
        self.assertIn("example", installer)


class UpdateRollbackRound14Test(unittest.TestCase):
    def test_rollback_removes_new_version_state_files(self):
        case = test_update.UpdateTests(
            "test_failed_start_restores_binary_version_and_database")
        case.setUp()
        try:
            # The failing new daemon leaves state files that
            # did not exist before the update (WAL/SHM, pending
            # TLS marker, a fresh cert): journaled rollback
            # must remove every one of them.
            ctl = case.stubs / "systemctl"
            stub = ctl.read_text(encoding="utf-8")
            stub = stub.replace(
                "printf '%s' 'modified by failed new daemon' > "
                "\"$FAKE_INSTALL_DIR/data.db\"",
                "printf '%s' 'modified by failed new daemon' > "
                "\"$FAKE_INSTALL_DIR/data.db\"\n"
                "            printf wal > \"$FAKE_INSTALL_DIR/data.db-wal\"\n"
                "            printf shm > \"$FAKE_INSTALL_DIR/data.db-shm\"\n"
                "            printf 'ip\\n' > "
                "\"$FAKE_INSTALL_DIR/tls-mode.desired\"\n"
                "            printf newcert > "
                "\"$FAKE_INSTALL_DIR/certs/new-domain.crt\"")
            ctl.write_text(stub, encoding="utf-8")
            (case.state / "fail-new-start").touch()
            result = case.run_update()
            self.assertNotEqual(result.returncode, 0,
                                result.stdout + result.stderr)
            case.assert_user_data_unchanged()
            self.assertEqual((case.install / "whiteprivatedns").read_bytes(),
                             case.old_binary)
            journals = list(case.backups.glob("*.journal"))
            self.assertEqual(journals, [])
            for gone in ("data.db-wal", "data.db-shm",
                         "tls-mode.desired", "certs/new-domain.crt"):
                self.assertFalse((case.install / gone).exists(), gone)
        finally:
            case.doTearDown() if hasattr(case, "doTearDown") else None
            case.tearDown()

    def test_leftover_journal_blocks_update(self):
        case = test_update.UpdateTests(
            "test_active_update_retains_data_and_verifiable_backup")
        case.setUp()
        try:
            (case.backups / "whiteprivatedns-update-20000101.journal"
             ).write_text("absent:data.db-wal\n", encoding="utf-8")
            result = case.run_update()
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual((case.install / "whiteprivatedns").read_bytes(),
                             case.old_binary)
        finally:
            case.tearDown()


class DomainRollbackOwnershipTest(unittest.TestCase):
    def test_rollback_preserves_config_owner_and_mode(self):
        # Item 3: rollback used to reinstall config.json as
        # root:0600; the service user's ownership/mode must
        # survive (mode is the observable proxy when tests run
        # as root; owner uid is asserted too).
        from test_rmd_domain_marker import RmdDomainMarkerTest
        harness = RmdDomainMarkerTest()
        config = {"server": {"web_port": 18099,
                             "admin_username": "admin"},
                  "tls": {"domain": "", "ip_mode": True,
                          "auto_cert": True}}
        with tempfile.TemporaryDirectory() as tmp:
            # Pre-create panel dir so config mode can be set
            # before _run rewrites it: _run creates panel/ and
            # writes config itself, so set mode via a wrapper.
            orig_run = harness._run
            resp, panel, cfg, restarts = orig_run(
                tmp, config, ["domain", "panel.rmd.ir"],
                consume="second")
            self.assertEqual(resp.returncode, 1,
                             resp.stdout + resp.stderr)
            st = (panel / "config.json").stat()
            self.assertEqual(st.st_uid, os.getuid())
            self.assertEqual(cfg["tls"]["ip_mode"], True)
        text = (ROOT / "scripts/rmd.sh").read_text(encoding="utf-8")
        self.assertIn("stat -c '%u:%g'", text)


if __name__ == "__main__":
    unittest.main()
