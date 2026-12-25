#!/usr/bin/env python3
"""Round 10 regression tests (script side).

Bugs: restore of a normal ACME cert layout, ssl_issue hooks
checking service state at run time, symlinked backups/ in
rmd backup, backup_dir traversal in the panel root helper,
custom data_dir staged-update paths, update.sh manual start,
install.sh domain-write failure swallowed, panel uninstall
resolv.conf + dangling node units. Go-side bugs are covered
by round10 Go tests.
"""

import io
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[2]


def read(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


def run(cmd, env=None, timeout=60, stdin=None):
    full = dict(os.environ)
    full.update(env or {})
    return subprocess.run(cmd, capture_output=True, text=True,
                          env=full, timeout=timeout, input=stdin)


def make_backup(path, cert_links=True, escape=False):
    with tarfile.open(path, "w:gz") as tar:
        for name, data in (("config.json", b"{}"), ("data.db", b"db"),
                           ("master.key", b"k")):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        for name in ("certs", "certs/acme",
                     "certs/acme/dns.example.com.gen-abc"):
            info = tarfile.TarInfo(name)
            info.type = tarfile.DIRTYPE
            tar.addfile(info)
        for name, data in (
                ("certs/acme/dns.example.com.gen-abc/cert.pem", b"CERT"),
                ("certs/acme/dns.example.com.gen-abc/key.pem", b"KEY")):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        if cert_links:
            for name, target in (
                    ("certs/acme/dns.example.com.current",
                     "dns.example.com.gen-abc"),
                    ("certs/acme/dns.example.com.crt",
                     "dns.example.com.current/cert.pem"),
                    ("certs/acme/dns.example.com.key",
                     "dns.example.com.current/key.pem")):
                info = tarfile.TarInfo(name)
                info.type = tarfile.SYMTYPE
                info.linkname = target
                tar.addfile(info)
        if escape:
            info = tarfile.TarInfo("certs/evil.pem")
            info.type = tarfile.SYMTYPE
            info.linkname = "../../etc/passwd"
            tar.addfile(info)


class RestoreCertLayoutTests(unittest.TestCase):
    def test_real_acme_layout_restores_as_links(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            archive = td / "backup.tar.gz"
            make_backup(archive)
            dest = td / "dest"
            (dest / "certs" / "acme" / "old.gen-1").mkdir(parents=True)
            (dest / "certs" / "acme" / "old.gen-1" / "cert.pem").write_text("OLD")
            os.symlink("old.gen-1", dest / "certs" / "acme" / "old.current")
            os.symlink("old.current/cert.pem",
                       dest / "certs" / "acme" / "old.crt")
            proc = run(["bash", str(ROOT / "scripts/restore.sh"),
                        "--check", str(archive)])
            self.assertEqual(proc.returncode, 0, proc.stderr)
            proc = run(["bash", str(ROOT / "scripts/restore.sh"),
                        "--yes", "--data-dir", str(dest), str(archive)])
            self.assertEqual(proc.returncode, 0, proc.stderr)
            acme = dest / "certs" / "acme"
            self.assertTrue((acme / "dns.example.com.current").is_symlink())
            self.assertTrue((acme / "dns.example.com.crt").is_symlink())
            self.assertEqual(
                (acme / "dns.example.com.crt").read_text(), "CERT")
            self.assertEqual(
                (acme / "dns.example.com.key").read_text(), "KEY")

    def test_escaping_cert_link_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            archive = Path(td) / "backup.tar.gz"
            make_backup(archive, escape=True)
            proc = run(["bash", str(ROOT / "scripts/restore.sh"),
                        "--check", str(archive)])
            self.assertNotEqual(proc.returncode, 0)


class SslHookRuntimeTests(unittest.TestCase):
    """Hooks must sample service state when they RUN (acme.sh
    reuses them at every renewal), not bake in install-time
    state."""

    def run_ssl(self, td, active):
        stubs = td / "stubs"
        stubs.mkdir()
        state = td / "svc-state"
        state.write_text("active" if active else "inactive")
        log = td / "calls.log"
        (stubs / "systemctl").write_text(f"""#!/bin/sh
echo "systemctl $*" >> "{log}"
case "$1" in
  is-active) [ "$(cat "{state}")" = active ] ;;
  stop) echo inactive > "{state}" ;;
  start|restart) echo active > "{state}" ;;
esac
""")
        # acme stub: execute the pre/post hooks like acme.sh does,
        # and the reloadcmd at install-cert time.
        (stubs / "acme.sh").write_text(f"""#!/bin/sh
echo "acme $*" >> "{log}"
pre=""; post=""; reload=""
while [ $# -gt 0 ]; do
  case "$1" in
    --pre-hook) pre="$2" ;;
    --post-hook) post="$2" ;;
    --reloadcmd) reload="$2" ;;
    --key-file) key="$2" ;;
    --fullchain-file) cert="$2" ;;
  esac
  shift
done
[ -n "$pre" ] && eval "$pre"
[ -n "$post" ] && eval "$post"
if [ -n "$reload" ]; then
  printf 'key' > "$key"; printf 'cert' > "$cert"
  eval "$reload"
fi
exit 0
""")
        (stubs / "socat").write_text("#!/bin/sh\nexit 0\n")
        for stub in stubs.iterdir():
            stub.chmod(0o755)
        dest = td / "certs"
        dest.mkdir()
        proc = run(["bash", str(ROOT / "scripts/ssl_issue.sh"),
                    "dns.example.com", "admin@example.com", str(dest)],
                   env={"PATH": f"{stubs}:{os.environ['PATH']}",
                        "HOME": str(td)})
        return proc, state.read_text().strip(), log.read_text()

    def test_active_service_stopped_then_restarted(self):
        with tempfile.TemporaryDirectory() as td:
            proc, state, calls = self.run_ssl(Path(td), active=True)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("systemctl stop", calls)
            self.assertIn("systemctl start", calls)
            self.assertEqual(state, "active")

    def test_inactive_service_stays_down(self):
        with tempfile.TemporaryDirectory() as td:
            proc, state, calls = self.run_ssl(Path(td), active=False)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            executed = [ln for ln in calls.splitlines()
                        if ln.startswith("systemctl ")]
            self.assertFalse(any(" start" in ln or " restart" in ln
                                 or " stop" in ln for ln in executed),
                             executed)
            self.assertEqual(state, "inactive")

    def test_stale_marker_does_not_resurrect(self):
        text = read("scripts/ssl_issue.sh")
        self.assertIn(".ssl-hook-stopped-service", text)
        self.assertIn("3600", text)
        self.assertIn("is-active --quiet", text)


class RmdBackupSymlinkTests(unittest.TestCase):
    def test_symlinked_backups_refused_target_untouched(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            panel = td / "panel"
            panel.mkdir()
            for name in ("config.json", "data.db", "master.key"):
                (panel / name).write_text("x")
            victim = td / "victim"
            victim.mkdir()
            (victim / "rmd-backup-old.tar.gz").write_text("keep")
            os.symlink(victim, panel / "backups")
            proc = run(["bash", str(ROOT / "scripts/rmd.sh"), "backup"],
                       env={"RMD_PANEL_DIR": str(panel),
                            "RMD_LOCK_FILE": str(td / "lock")})
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("symlink", proc.stdout + proc.stderr)
            self.assertEqual(
                (victim / "rmd-backup-old.tar.gz").read_text(), "keep")
            self.assertEqual(len(list(victim.iterdir())), 1)


class PanelHelperContainmentTests(unittest.TestCase):
    def test_backup_dir_traversal_rejected(self):
        text = read("scripts/install-rmd-panel.sh")
        block = text[text.index('backup_dir="$('):]
        block = block[:block.index("rollback()") if "rollback()" in block
                      else 4000]
        self.assertIn("backup_name=", block)
        self.assertIn("*/*|*..*", block)
        self.assertIn("readlink -f", block)

    def test_rollback_stop_proven(self):
        text = read("scripts/install-rmd-panel.sh")
        self.assertIn("did not stop; rollback aborted", text)


class NodeCustomDataDirTests(unittest.TestCase):
    def test_staged_paths_use_real_data_dir(self):
        text = read("scripts/install-rmd-node.sh")
        self.assertIn("instance_data_dir_real()", text)
        self.assertIn("INST_CFG_DATA_DIR_REAL", text)
        # No active hardcoded staged path remains.
        for line in text.splitlines():
            if "/data/update-staged.json" in line:
                self.assertTrue(line.lstrip().startswith("#"), line)


class UpdateManualStartTests(unittest.TestCase):
    def test_manual_start_contract(self):
        text = read("scripts/update.sh")
        # Final start becomes restart when the service is active
        # again (manual start after our stop).
        self.assertIn('systemctl restart "$SERVICE"', text)
        self.assertIn("UNEXPECTED_ACTIVE", text)
        # State re-read after the backup tar as well.
        self.assertGreaterEqual(text.count("refresh_was_active"), 3)


class InstallDomainWriteTests(unittest.TestCase):
    def test_domain_write_failure_not_swallowed(self):
        for rel in ("scripts/install.sh", "scripts/install-offline.sh",
                    "offline-bundle/install.sh"):
            text = read(rel)
            block = text[text.index("WPDNS_DOMAIN="):]
            block = block[:3000]
            self.assertNotIn("|| true", block.split("USER_DOMAIN")[0]
                             if "USER_DOMAIN" in block else block, rel)
            self.assertIn("landed", block, rel)


class UninstallTests(unittest.TestCase):
    def setup_tree(self, td, resolv_kind="symlink"):
        panel = td / "panel"
        panel.mkdir()
        for name in ("config.json", "data.db", "master.key"):
            (panel / name).write_text("x")
        systemd = td / "systemd"
        (systemd / "multi-user.target.wants").mkdir(parents=True)
        for unit in ("rmd-panel.service", "rmd-node-x.service",
                     "rmd-node-x-update.path",
                     "rmd-node-x-update.service"):
            (systemd / unit).write_text("[Unit]\n")
            os.symlink(systemd / unit,
                       systemd / "multi-user.target.wants" / unit)
        etc = td / "etc"
        helper = etc / "rmd-node-x"
        helper.mkdir(parents=True)
        for name in ("apply-staged-update.sh", ".apply-bin",
                     "binary.sha256"):
            (helper / name).write_text("x")
        resolv = td / "resolv.conf"
        resolv.write_text("nameserver 1.1.1.1\n")
        dropin = td / "resolved.conf.d" / "rmd-panel.conf"
        dropin.parent.mkdir()
        dropin.write_text("[Resolve]\n")
        marker_dir = etc / "rmd-panel"
        marker_dir.mkdir(parents=True, exist_ok=True)
        if resolv_kind == "symlink":
            (marker_dir / ".resolv-backup").write_text(
                "symlink\n/run/systemd/resolve/stub-resolv.conf\n")
        elif resolv_kind == "file":
            (marker_dir / ".resolv-backup").write_text(
                "file\nnameserver 192.168.1.1\n")
        elif resolv_kind == "absent":
            (marker_dir / ".resolv-backup").write_text("absent\n")
        stubs = td / "stubs"
        stubs.mkdir()
        (stubs / "systemctl").write_text("""#!/bin/sh
case "$1" in
  is-active) exit 3 ;;
  list-unit-files) exit 0 ;;
esac
exit 0
""")
        (stubs / "systemctl").chmod(0o755)
        env = {
            "PATH": f"{stubs}:{os.environ['PATH']}",
            "RMD_PANEL_DIR": str(panel),
            "RMD_LOCK_FILE": str(td / "lock"),
            "RMD_SYSTEMD_DIR": str(systemd),
            "RMD_RESOLV_CONF": str(resolv),
            "RMD_RESOLVED_DROPIN": str(dropin),
            "RMD_ETC_DIR": str(etc),
        }
        return panel, systemd, etc, resolv, dropin, env

    def test_uninstall_units_helpers_resolv_symlink(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            panel, systemd, etc, resolv, dropin, env = \
                self.setup_tree(td, "symlink")
            proc = run(["bash", str(ROOT / "scripts/rmd.sh"), "uninstall"],
                       env=env, stdin="DELETE\n", timeout=120)
            self.assertEqual(proc.returncode, 0,
                             proc.stdout + proc.stderr)
            self.assertEqual(list(systemd.glob("rmd-*")), [])
            self.assertEqual(
                list((systemd / "multi-user.target.wants").iterdir()), [])
            self.assertEqual(list((etc / "rmd-node-x").iterdir()), [])
            self.assertFalse(dropin.exists())
            self.assertTrue(resolv.is_symlink())
            self.assertEqual(os.readlink(resolv),
                             "/run/systemd/resolve/stub-resolv.conf")

    def test_uninstall_resolv_file_and_absent(self):
        for kind, check in (
                ("file", lambda r: r.read_text() ==
                 "nameserver 192.168.1.1\n"),
                ("absent", lambda r: not r.exists()
                 and not r.is_symlink())):
            with tempfile.TemporaryDirectory() as td:
                td = Path(td)
                _, _, _, resolv, _, env = self.setup_tree(td, kind)
                proc = run(
                    ["bash", str(ROOT / "scripts/rmd.sh"), "uninstall"],
                    env=env, stdin="DELETE\n", timeout=120)
                self.assertEqual(proc.returncode, 0,
                                 proc.stdout + proc.stderr)
                self.assertTrue(check(resolv), kind)


class BundleSyncTests(unittest.TestCase):
    def test_bundle_copies_identical(self):
        for canonical, bundle in (
                ("scripts/install-offline.sh", "offline-bundle/install.sh"),
                ("scripts/restore.sh", "offline-bundle/scripts/restore.sh"),
                ("scripts/ssl_issue.sh",
                 "offline-bundle/scripts/ssl_issue.sh")):
            self.assertEqual(read(canonical), read(bundle),
                             f"{canonical} != {bundle}")


if __name__ == "__main__":
    unittest.main()
