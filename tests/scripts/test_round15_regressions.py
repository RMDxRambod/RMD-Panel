#!/usr/bin/env python3
"""Round 15 regressions: installer/node/update/backup audit.

1. staged-update unit can take the shared /run/lock lock
2. predictable locks refuse symlink/FIFO, no lockless continue
3. panel update request expiry + anti-downgrade + queue cleanup
4. reinstall --dry-run is read-only even with node.json missing
5. install --yes without --name never prompts (default node1)
6. instance/connection name ambiguity is explicit
7. restore proves scratch space before extracting
8. restore preserves a pre-existing mask, reports unmask failure
9. TLS probes are time-bounded
10. domain rollback uses the real previous state (mirror/probe)
11. legacy installer rejects example/IP/local/test domains
12. node uninstall proves archive space before stopping,
    reports the real restart outcome
13. shared rmd CLI is never downgraded by an older installer
14. ACME renewal first pass is immediate (Go test)
15. migration kills only the legacy service, sweeps cron/wants
16. node certificate SAN mismatch reissues
17. panel uninstall stops the rollback transient unit
18. bounded state-file reads (Go tests + restore marker grammar)
"""
import hashlib
import json
import re
import io
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_rmd_node_installer import (  # noqa: E402
    CODE, CODE2, IP1, IP2, PANEL_A, PANEL_B, InstallerTestCase, write)

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts"


def read(name):
    return (SCRIPTS / name).read_text(encoding="utf-8")


def extract_function(text, name):
    start = text.index(f"\n{name}() {{") + 1
    end = text.index("\n}\n", start) + 3
    return text[start:end]


def bash(script, timeout=30):
    return subprocess.run(["bash", "-c", script], capture_output=True,
                          text=True, timeout=timeout)


class NodeRound15Test(InstallerTestCase):
    def inst(self, name="node1"):
        return self.srv.root / f"opt/rmd-node-{name}"

    # ---- 1: staged-update unit writable paths include the lock dir
    def test_update_unit_can_take_shared_lock(self):
        resp = self.install("node1", IP1)
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        unit = (self.srv.root /
                "etc/systemd/system/rmd-node-node1-update.service"
                ).read_text(encoding="utf-8")
        self.assertIn("ProtectSystem=strict", unit)
        rw = [line for line in unit.splitlines()
              if line.startswith("ReadWritePaths=")]
        self.assertTrue(rw, unit)
        self.assertIn("/run/lock", rw[0])

    # ---- 2: symlink lock refused, target untouched
    def test_installer_lock_symlink_refused(self):
        resp = self.install("node1", IP1)
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        lock = self.srv.root / "run/lock/rmd-node-node1.lock"
        self.assertTrue(lock.exists(), list(
            (self.srv.root / "run").rglob("*")))
        victim = self.srv.root / "opt/other-panel/config.yml"
        before = victim.read_bytes()
        lock.unlink()
        lock.symlink_to(victim)
        resp = self.srv.run(["reinstall", "--name", "node1", "--yes"])
        self.assertNotEqual(resp.returncode, 0)
        self.assertEqual(victim.read_bytes(), before)

    # ---- 4: dry-run with missing node.json writes nothing
    def test_reinstall_dry_run_missing_config_read_only(self):
        resp = self.install("node1", IP1)
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        # Credential carries panel_url (real daemon shape), so a
        # real reinstall could rebuild node.json from it.
        cred_path = self.inst() / "data/panels/node1/node-credential.json"
        cred = json.loads(cred_path.read_text(encoding="utf-8"))
        cred["panel_url"] = PANEL_A
        cred["instance_id"] = self.config("node1")["instance_id"]
        cred_path.write_text(json.dumps(cred), encoding="utf-8")
        config = self.inst() / "node.json"
        config.unlink()
        before = self.srv.snapshot()
        resp = self.srv.run(
            ["reinstall", "--name", "node1", "--yes", "--dry-run"])
        out = resp.stdout + resp.stderr
        self.assertEqual(resp.returncode, 0, out)
        self.assertIn("dry-run", out)
        self.assertFalse(config.exists(),
                         "dry-run rebuilt node.json on disk")
        self.assertEqual(before, self.srv.snapshot())

    # ---- 5: install --yes without --name uses node1, no prompt
    def test_install_yes_without_name_defaults_node1(self):
        resp = self.srv.run(
            ["install", "--yes", "--mode", "standalone", "--ip", IP1],
            {"RMD_NODE_JOIN_CODE": CODE, "RMD_PANEL_URL": PANEL_A})
        out = resp.stdout + resp.stderr
        self.assertEqual(resp.returncode, 0, out)
        self.assertTrue((self.inst("node1") / "node.json").exists(), out)

    # ---- 6: ambiguous name: explicit error + disambiguation
    def test_ambiguous_instance_connection_name(self):
        self.srv.set_ips([IP1, IP2, "203.0.113.12"])
        resp = self.install("alpha", "203.0.113.12", mode="standalone",
                            panel=PANEL_A, code=CODE)
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        resp = self.install("gw1", IP1, mode="gateway")
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        resp = self.install("alpha", IP1, mode=None,
                            panel=PANEL_B, code=CODE2,
                            extra=["--gateway", "gw1"])
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)

        resp = self.srv.run(["reinstall", "--name", "alpha", "--yes"])
        out = resp.stdout + resp.stderr
        self.assertNotEqual(resp.returncode, 0, out)
        self.assertIn("مبهم", out)
        self.assertIn("--instance --name alpha", out)
        self.assertIn("--gateway gw1 --name alpha", out)

        resp = self.srv.run(["uninstall", "--name", "alpha", "--yes"])
        out = resp.stdout + resp.stderr
        self.assertNotEqual(resp.returncode, 0, out)
        self.assertIn("مبهم", out)
        # Nothing was deleted by either ambiguous call.
        self.assertTrue(self.inst("alpha").exists())
        names = [p["name"] for p in self.config("gw1")["panels"]]
        self.assertIn("alpha", names)

        # Explicit connection delete leaves the instance alone.
        resp = self.srv.run(["uninstall", "--gateway", "gw1",
                             "--name", "alpha", "--yes"])
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        self.assertTrue(self.inst("alpha").exists())
        names = [p["name"] for p in self.config("gw1")["panels"]]
        self.assertNotIn("alpha", names)

    # ---- 12: archive space proven before stop; honest restart
    def test_uninstall_archive_space_before_stop(self):
        resp = self.install("node1", IP1)
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        write(self.srv.bin / "df",
              '#!/bin/sh\n'
              'echo "Filesystem 1024-blocks Used Available Capacity Mounted on"\n'
              'echo "/dev/sda1 50000000 49999999 1 100% /"\n', 0o755)
        self.srv.clear_systemctl_log()
        resp = self.srv.run(["uninstall", "--name", "node1", "--yes"])
        out = resp.stdout + resp.stderr
        self.assertNotEqual(resp.returncode, 0, out)
        self.assertIn("فضای آزاد برای آرشیو", out)
        self.assertIn("سرویس متوقف نشد", out)
        self.assertNotIn("systemctl stop rmd-node-node1.service",
                         self.srv.systemctl_log())
        self.assertTrue(self.inst().exists())

    def test_uninstall_archive_failure_reports_real_restart(self):
        resp = self.install("node1", IP1)
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        # Archive creation fails (tar stub) and the restart fails.
        write(self.srv.bin / "tar", "#!/bin/sh\nexit 1\n", 0o755)
        (self.srv.state / "fail-once-rmd-node-node1.service").touch()
        resp = self.srv.run(["uninstall", "--name", "node1", "--yes"])
        out = resp.stdout + resp.stderr
        self.assertNotEqual(resp.returncode, 0, out)
        self.assertIn("حذف انجام نشد", out)
        self.assertIn("دوباره بالا نیامد", out)
        self.assertTrue(self.inst().exists())

    # ---- 16: stale-SAN certificate is reissued, fresh one reused
    def test_certificate_san_mismatch_reissued(self):
        resp = self.install("node1", IP1)
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        cert = self.inst() / "certs/node.crt"
        key = self.inst() / "certs/node.key"
        # Plant a valid pair whose SAN names another address.
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048",
             "-keyout", str(key), "-out", str(cert), "-days", "365",
             "-nodes", "-subj", "/CN=node1",
             "-addext", "subjectAltName=IP:10.9.9.9"],
            check=True, capture_output=True)
        resp = self.srv.run(["reinstall", "--name", "node1", "--yes"])
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        san = subprocess.run(
            ["openssl", "x509", "-in", str(cert), "-noout",
             "-ext", "subjectAltName"],
            capture_output=True, text=True).stdout
        self.assertIn(IP1, san)
        self.assertNotIn("10.9.9.9", san)
        # A matching pair is reused byte-for-byte.
        digest = hashlib.sha256(cert.read_bytes()).hexdigest()
        resp = self.srv.run(["reinstall", "--name", "node1", "--yes"])
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        self.assertEqual(
            hashlib.sha256(cert.read_bytes()).hexdigest(), digest)


class LockAndProbeStaticTest(unittest.TestCase):
    # ---- 2: every lock site uses the safe opener / no lockless path
    def test_lock_sites_hardened(self):
        for name in ("rmd.sh", "install-rmd-node.sh",
                     "install-rmd-panel.sh", "install.sh",
                     "install-offline.sh", "migrate-from-v1.sh",
                     "uninstall.sh", "update.sh"):
            text = read(name)
            self.assertIn("secure_lock_open", text, name)
            code = "\n".join(
                line for line in text.splitlines()
                if not line.lstrip().startswith("#"))
            self.assertIsNone(re.search(r"exec [0-9]+>[^&]", code), name)
        rmd = read("rmd.sh")
        self.assertIn("بدون قفل ادامه پیدا نمی‌کند", rmd)
        node_go = (ROOT / "internal/nodeagent/apply_update.go").read_text(
            encoding="utf-8")
        self.assertIn("openInstanceLockFile", node_go)
        lock_unix = (ROOT / "internal/nodeagent/instance_lock_unix.go"
                     ).read_text(encoding="utf-8")
        self.assertIn("O_NOFOLLOW", lock_unix)

    def test_secure_lock_open_behavior(self):
        fn = extract_function(read("rmd.sh"), "secure_lock_open")
        with tempfile.TemporaryDirectory() as tmp:
            script = f"""
{fn}
cd {tmp}
echo keep > victim
ln -s victim link.lock
if secure_lock_open 9 link.lock root; then echo SYMLINK-ACCEPTED; else echo symlink-refused; fi
cat victim
secure_lock_open 9 "sp ace.lock" root && flock -n 9 && echo space-ok
echo x > wide.lock; chmod 0666 wide.lock
secure_lock_open 8 wide.lock root && stat -c %a wide.lock
"""
            resp = bash(script)
            self.assertEqual(resp.returncode, 0, resp.stderr)
            self.assertIn("symlink-refused", resp.stdout)
            self.assertNotIn("SYMLINK-ACCEPTED", resp.stdout)
            self.assertIn("keep", resp.stdout)
            self.assertIn("space-ok", resp.stdout)
            self.assertIn("644", resp.stdout)

    # ---- 9: every openssl probe is time-bounded
    def test_tls_probes_have_timeout(self):
        for name in ("rmd.sh", "install-rmd-panel.sh"):
            for line in read(name).splitlines():
                if "openssl s_client" in line:
                    self.assertIn("timeout 5 openssl s_client", line,
                                  f"{name}: {line}")


class PanelRequestStaticTest(unittest.TestCase):
    # ---- 3: expiry, anti-downgrade, queue cleanup
    def test_request_expiry_and_anti_downgrade(self):
        panel = read("install-rmd-panel.sh")
        self.assertIn('"requested_at"', panel)
        self.assertIn("86400", panel)
        self.assertIn("version_newer", panel)
        self.assertIn("downgrade", panel)
        # Manual install supersedes queued/spill requests.
        self.assertIn(".update-request.queued.*", panel)
        rmd = read("rmd.sh")
        self.assertIn(".update-request.queued", rmd)

    def test_version_newer_behavior(self):
        fn = extract_function(read("install-rmd-panel.sh"),
                              "version_newer")
        script = fn + """
check() { if version_newer "$1" "$2"; then echo "$1>$2"; else echo "$1<=$2"; fi; }
check v1.0.57 v1.0.56
check v1.0.56 v1.0.56
check v1.0.56 v1.0.57
check v1.0.0 v1.0.0-beta.1
check v1.0.0-beta.10 v1.0.0-beta.2
check v1.0.0-beta.2 v1.0.0-beta.10
"""
        resp = bash(script)
        self.assertEqual(resp.returncode, 0, resp.stderr)
        self.assertEqual(resp.stdout.splitlines(), [
            "v1.0.57>v1.0.56", "v1.0.56<=v1.0.56", "v1.0.56<=v1.0.57",
            "v1.0.0>v1.0.0-beta.1", "v1.0.0-beta.10>v1.0.0-beta.2",
            "v1.0.0-beta.2<=v1.0.0-beta.10",
        ])


class RestoreRound15Test(unittest.TestCase):
    def make_archive(self, path, values):
        with tarfile.open(path, "w:gz") as out:
            for name, value in values.items():
                info = tarfile.TarInfo(name)
                info.size = len(value)
                out.addfile(info, io.BytesIO(value))

    # ---- 7: scratch space proven before extraction
    def test_scratch_space_checked_before_extract(self):
        shm = Path("/dev/shm")
        if not shm.is_dir():
            self.skipTest("no /dev/shm")
        free = shutil.disk_usage(shm).free
        if free > 4 * 1024**3:
            self.skipTest("/dev/shm too large to simulate")
        with tempfile.TemporaryDirectory(dir=shm) as tmp:
            base = Path(tmp)
            target = base / "target"
            target.mkdir()
            (target / "data.db").write_bytes(b"old-db")
            (target / "master.key").write_bytes(b"old-key")
            # Sparse member: header says >free, archive stays tiny.
            big = base / "big.db"
            with open(big, "wb") as fh:
                fh.truncate(free + 64 * 1024 * 1024)
            archive = base / "backup.tar.gz"
            with tarfile.open(archive, "w:gz") as out:
                out.add(big, arcname="data.db")
                info = tarfile.TarInfo("master.key")
                info.size = 3
                out.addfile(info, io.BytesIO(b"key"))
            resp = subprocess.run(
                ["bash", str(SCRIPTS / "restore.sh"), str(archive),
                 "--data-dir", str(target), "--yes"],
                capture_output=True, text=True, timeout=120)
            out = resp.stdout + resp.stderr
            self.assertNotEqual(resp.returncode, 0, out)
            self.assertIn("Not enough free space to stage", out)
            self.assertIn("nothing was extracted", out)
            self.assertEqual((target / "data.db").read_bytes(), b"old-db")

    # ---- 8 + 10: mask preservation and marker grammar (static;
    # production restore needs systemd, covered by the container
    # harness in test_restore_production.py)
    def test_mask_preservation_and_marker_grammar(self):
        text = read("restore.sh")
        self.assertIn("UnitFileState", text)
        self.assertIn("prev_mask", text)
        self.assertIn("masked-runtime", text)
        self.assertIn("could not be unmasked", text)
        self.assertIn("tls-mode.current", text)
        self.assertIn("'ip', 'none'", text)

    def test_restore_accepts_none_markers_and_removes_stale(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            target = base / "target"
            target.mkdir()
            (target / "data.db").write_bytes(b"old-db")
            (target / "master.key").write_bytes(b"old-key")
            (target / "tls-mode.current").write_text(
                "domain:stale.rmd.ir\n")
            archive = base / "backup.tar.gz"
            self.make_archive(archive, {
                "data.db": b"new-db", "master.key": b"new-key",
                "tls-mode.desired": b"none\n",
            })
            resp = subprocess.run(
                ["bash", str(SCRIPTS / "restore.sh"), str(archive),
                 "--data-dir", str(target), "--yes"],
                capture_output=True, text=True, timeout=60)
            self.assertEqual(resp.returncode, 0,
                             resp.stdout + resp.stderr)
            self.assertEqual(
                (target / "tls-mode.desired").read_text(), "none\n")
            self.assertFalse((target / "tls-mode.current").exists(),
                             "stale mirror survived restore")


class DomainAndCliTest(unittest.TestCase):
    # ---- 11: legacy domain validation
    def test_legacy_domain_validation(self):
        for name in ("install.sh", "install-offline.sh"):
            text = read(name)
            fns = (extract_function(text, "normalize_domain")
                   + extract_function(text, "validate_domain"))
            script = fns + """
for d in panel.rmd.ir dns.example.com example.com 1.2.3.4 \\
         panel.localhost panel.local panel.test panel.invalid \\
         -bad.rmd.ir bad-.rmd.ir a..rmd.ir yourdomain.com \\
         placeholder.ir panel.123 localhost; do
    if validate_domain "$(normalize_domain "$d")"; then
        echo "accept $d"
    else
        echo "reject $d"
    fi
done
validate_domain "$(normalize_domain 'Panel.RMD.IR.')" && echo accept-upper
"""
            resp = bash(script)
            self.assertEqual(resp.returncode, 0, resp.stderr)
            lines = resp.stdout.splitlines()
            self.assertEqual(lines[0], "accept panel.rmd.ir", name)
            self.assertTrue(all(l.startswith("reject ")
                                for l in lines[1:-1]), (name, lines))
            self.assertEqual(lines[-1], "accept-upper", name)

    # ---- 13: shared CLI downgrade guard + version stamp
    def test_cli_downgrade_guard(self):
        for name in ("install-rmd-node.sh", "install-rmd-panel.sh"):
            text = read(name)
            self.assertIn("rmd_cli_installed_version", text, name)
            self.assertIn("rmd_cli_stamp_version", text, name)
            self.assertIn("تازه‌تر است و دست نخورد", text, name)
        fn = extract_function(read("install-rmd-node.sh"),
                              "rmd_cli_version_newer")
        script = fn + """
rmd_cli_version_newer v1.0.57 v1.0.56 && echo newer
rmd_cli_version_newer v1.0.56 v1.0.57 || echo not-newer
rmd_cli_version_newer v1.0.56 v1.0.56 || echo equal
"""
        resp = bash(script)
        self.assertEqual(resp.returncode, 0, resp.stderr)
        self.assertEqual(resp.stdout.splitlines(),
                         ["newer", "not-newer", "equal"])

    # ---- 10: rollback captures the real previous state
    def test_domain_rollback_uses_real_state(self):
        rmd = read("rmd.sh")
        self.assertIn("tls-mode.current", rmd)
        self.assertIn("capture_prev_tls_marker", rmd)
        self.assertIn("PREV_TLS_MARKER", rmd)
        self.assertIn("حدس زده شد", rmd)
        # Mirror travels with backups.
        self.assertIn("tls-mode.current", read("uninstall.sh"))
        self.assertIn("tls-mode.current", read("update.sh"))

    # ---- 17: uninstall knows the rollback transient unit
    def test_uninstall_stops_rollback_unit(self):
        rmd = read("rmd.sh")
        self.assertIn("rmd-panel-rollback.service", rmd)
        self.assertIn("reset-failed", rmd)


class MigrateRound15Test(unittest.TestCase):
    # ---- 15: scoped kill, cron/wants sweep, honest verification
    def test_migration_scoped_kill_and_sweep(self):
        text = read("migrate-from-v1.sh")
        self.assertNotIn("pkill -x hyperdns", text.replace(
            "`pkill -x hyperdns`", ""))
        self.assertNotIn("pkill -9", text)
        self.assertIn("kill_legacy_processes", text)
        self.assertIn("/proc/${pid}/exe", text)
        self.assertIn("collect_cron_files", text)
        self.assertIn("/etc/crontab", text)
        self.assertIn("collect_wants_links", text)
        self.assertIn("*.wants/hyperdns.service", text)
        self.assertIn("foreign", text)


if __name__ == "__main__":
    unittest.main()
