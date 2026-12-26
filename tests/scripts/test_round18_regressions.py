#!/usr/bin/env python3
"""Round 18 regressions: install/node audit.

1. legacy archive fsync (file+dir) before delete, all paths,
   node without python3 too
2. panel update helper worst-case time budget, TimeoutStop,
   resume health/rollback
3. panel reinstall cap + installer download in one budget,
   no SIGKILL mid-swap (Go side in round18_test.go)
4. node resource floor + cgroup/LXC preflight
5. binary download dir: /tmp noexec/tmpfs check + fallback
6. v1 migration without ss fail-closed; old binary timeout +
   non-root
7. benchmark panel clock + slot-after-persist (Go)
Lorena's install command stays byte-identical; offline sync.
"""
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_rmd_node_installer import IP1, InstallerTestCase, write  # noqa: E402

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
    return subprocess.run(["/bin/bash", "-c", script], capture_output=True,
                          text=True, timeout=timeout, env=full)


class ArchiveFsyncTest(unittest.TestCase):
    def test_every_archive_path_fsyncs_before_delete(self):
        # migrate / uninstall / fresh-install archives gate the
        # delete on fsync_archive; update backup fsyncs both the
        # first take and the retake; node delete archive too.
        self.assertIn('fsync_archive "$ARCHIVE"',
                      read("migrate-from-v1.sh"))
        self.assertIn('fsync_archive "${BACKUP_ARCHIVE}"',
                      read("uninstall.sh"))
        for name in ("install.sh", "install-offline.sh"):
            self.assertIn('fsync_archive "${ARCHIVE}"', read(name), name)
        self.assertEqual(
            read("update.sh").count('fsync_archive "$BACKUP_ARCHIVE"'), 2)
        node = read("install-rmd-node.sh")
        self.assertIn('fsync_archive "${archive_file}"', node)
        # Snapshot data files fsync before COMPLETE.
        self.assertIn('fsync_tree "${tmp}"', node)
        # rmd backup: python3 or sync fallback.
        self.assertIn('sync "$f" "$d"', read("rmd.sh"))

    def test_fsync_fallback_without_python3(self):
        # Every fsync_archive falls back to GNU sync on file+dir;
        # node fsync_path does too (no python3 on the node).
        for name in ("migrate-from-v1.sh", "uninstall.sh", "install.sh",
                     "install-offline.sh", "update.sh",
                     "install-rmd-node.sh", "install-rmd-panel.sh"):
            text = read(name)
            self.assertIn('sync "$1" "$(dirname "$1")"', text, name)
        node = read("install-rmd-node.sh")
        fn = extract_function(node, "fsync_path")
        self.assertIn('sync "$1"', fn)
        self.assertNotIn("command -v python3 >/dev/null 2>&1 || return 0",
                         fn)

    def test_fsync_archive_functional(self):
        fn = extract_function(read("migrate-from-v1.sh"), "fsync_archive")
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "a.tar.gz"
            archive.write_bytes(b"x" * 4096)
            resp = bash(f'{fn}\nfsync_archive "{archive}" && echo ok\n')
            self.assertIn("ok", resp.stdout, resp.stderr)


class PanelHelperBudgetTest(unittest.TestCase):
    def test_helper_worst_case_budget_and_stop_tail(self):
        text = read("install-rmd-panel.sh")
        self.assertIn("TimeoutStartSec=3600s", text)
        self.assertIn("TimeoutStopSec=900s", text)
        self.assertNotIn("TimeoutStartSec=1800s", text)
        # Shared deadline caps downloads + installer phases.
        self.assertIn("HELPER_DEADLINE=$(( $(date +%s) + 3300 ))", text)
        self.assertIn('RMD_PANEL_INSTALL_DEADLINE_EPOCH="${HELPER_DEADLINE}"',
                      text)
        self.assertIn("RMD_PANEL_INSTALL_DEADLINE_EPOCH - $(date +%s) - 900",
                      text)
        self.assertIn('--retry-max-time "${_dl_budget}"', text)
        # Helper downloads capped at 120s each, not 300.
        self.assertNotIn("--max-time 300", text)
        # TERM forwarding to the installer child + wait.
        self.assertIn("trap 'kill -TERM \"${installer_pid}\"", text)

    def test_helper_resume_health_and_rollback(self):
        text = read("install-rmd-panel.sh")
        self.assertIn("RESUMED=1", text)
        self.assertIn("do_rollback() {", text)
        self.assertIn("ROLLBACK_ALREADY_APPLIED=1", text)
        self.assertIn(
            'resumed update ${tag} already in place; health-checking it',
            text)
        self.assertIn(
            'resumed rollback ${prev_version} already in place',
            text)
        # Orphaned pre-rollback snapshot is the rescue set.
        self.assertIn(".pre-rollback.*", text)
        # Rollback ignores TERM and finishes inside TimeoutStop.
        self.assertIn("trap '' TERM INT", text)


class NodeBudgetTest(InstallerTestCase):
    def test_update_unit_stop_tail_and_deadline(self):
        resp = self.install("node1", IP1)
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        unit = (self.srv.root /
                "etc/systemd/system/rmd-node-node1-update.service"
                ).read_text(encoding="utf-8")
        self.assertIn("TimeoutStartSec=2400s", unit)
        self.assertIn("TimeoutStopSec=660s", unit)
        text = read("install-rmd-node.sh")
        self.assertIn("RMD_NODE_INSTALLER_DEADLINE_EPOCH - $(date +%s) - 480",
                      text)
        self.assertIn('--retry-max-time "${dl_budget}"', text)


class ResourceFloorTest(InstallerTestCase):
    def test_memory_floor_refused(self):
        resp = self.install("node1", IP1, extra=["--memory-max", "128M"])
        self.assertNotEqual(resp.returncode, 0)
        self.assertIn("حداقل 256M", resp.stdout + resp.stderr)

    def test_cpu_floor_refused(self):
        resp = self.install("node1", IP1, extra=["--cpu-quota", "10%"])
        self.assertNotEqual(resp.returncode, 0)
        self.assertIn("حداقل 25%", resp.stdout + resp.stderr)

    def test_cgroup_memory_caps_preflight(self):
        # Host has 4GB available; the LXC cgroup caps at 512MB
        # with 450MB used -> effective 62MB -> fresh install dies
        # in preflight, naming the container.
        root = self.srv.root
        write(root / "proc/self/cgroup", "0::/lxc/node\n", 0o644)
        write(root / "proc/1/environ", "container=lxc\0PATH=/usr/bin\0",
              0o644)
        write(root / "sys/fs/cgroup/lxc/node/memory.max",
              str(512 * 1024 * 1024) + "\n", 0o644)
        write(root / "sys/fs/cgroup/lxc/node/memory.current",
              str(450 * 1024 * 1024) + "\n", 0o644)
        resp = self.srv.run(["preflight", "--ip", IP1])
        out = resp.stdout + resp.stderr
        self.assertNotEqual(resp.returncode, 0, out)
        self.assertIn("lxc", out)
        self.assertIn("cgroup", out)
        self.assertIn("256MB", out)

    def test_cgroup_cpu_caps_preflight(self):
        root = self.srv.root
        write(root / "proc/self/cgroup", "0::/\n", 0o644)
        write(root / "sys/fs/cgroup/cpu.max", "10000 100000\n", 0o644)
        resp = self.srv.run(["preflight", "--ip", IP1])
        out = resp.stdout + resp.stderr
        self.assertNotEqual(resp.returncode, 0, out)
        self.assertIn("CPU", out)
        self.assertIn("cgroup", out)


class DownloadDirTest(unittest.TestCase):
    def test_pick_dir_respects_usable_tmpdir(self):
        fn = extract_function(read("install.sh"),
                              "pick_binary_download_dir")
        with tempfile.TemporaryDirectory() as tmp:
            resp = bash(f'{fn}\npick_binary_download_dir\n',
                        env={"TMPDIR": tmp})
            self.assertEqual(resp.stdout.strip(), tmp, resp.stderr)

    def test_pick_dir_skips_unwritable_tmpdir(self):
        fn = extract_function(read("install.sh"),
                              "pick_binary_download_dir")
        with tempfile.TemporaryDirectory() as tmp:
            # Nonexistent TMPDIR (root ignores mode bits, so an
            # unwritable dir would still pass the probe here).
            locked = Path(tmp) / "does-not-exist"
            resp = bash(f'{fn}\npick_binary_download_dir\n',
                        env={"TMPDIR": str(locked)})
            picked = resp.stdout.strip()
            self.assertTrue(picked, resp.stderr)
            self.assertNotEqual(picked, str(locked))

    def test_all_binary_downloads_pick_dir(self):
        self.assertIn("pick_binary_download_dir", read("install.sh"))
        self.assertIn("pick_binary_download_dir", read("update.sh"))
        self.assertIn("pick_binary_download_dir",
                      read("install-rmd-panel.sh"))
        self.assertIn("pick_binary_download_dir",
                      read("install-rmd-node.sh"))
        # No binary download hardcodes /tmp any more.
        for name in ("install.sh", "update.sh", "install-rmd-panel.sh",
                     "install-rmd-node.sh"):
            text = read(name)
            self.assertNotIn("mktemp /tmp/rmd-panel-bin", text, name)
            self.assertNotIn("mktemp -d /tmp/whiteprivatedns-update",
                             text, name)
            self.assertNotIn("mktemp /tmp/whiteprivatedns-bin", text, name)


class MigrateGateTest(unittest.TestCase):
    def test_no_ss_fails_closed(self):
        text = read("migrate-from-v1.sh")
        self.assertIn("ss is unavailable; required-port occupation "
                      "cannot be verified", text)
        self.assertNotIn("could not be verified before deletion.\"",
                         text)
        # Functional: gate with a PATH that has no ss refuses.
        fns = "\n".join(extract_function(text, name) for name in (
            "legacy_exe_path", "migrate_gate_fail",
            "migrate_validate_domain", "migrate_preflight_gate"))
        with tempfile.TemporaryDirectory() as tmp:
            stub = Path(tmp) / "bin"
            stub.mkdir()
            for cmd in ("sed", "grep", "ls", "readlink", "head", "tr",
                        "cat", "awk"):
                target = subprocess.run(
                    ["bash", "-c", f"command -v {cmd}"],
                    capture_output=True, text=True).stdout.strip()
                if target:
                    (stub / cmd).symlink_to(target)
            write(stub / "systemctl", "#!/bin/sh\nexit 1\n")
            script = (
                'say() { printf "%s\\n" "$1"; }\n'
                'ok() { printf "ok %s\\n" "$1"; }\n'
                'warn() { printf "warn %s\\n" "$1"; }\n'
                f'MIGRATE_PREFIX="{tmp}"\n{fns}\n'
                "migrate_preflight_gate\n")
            resp = bash(script, env={"PATH": str(stub)})
            self.assertNotEqual(resp.returncode, 0, resp.stdout)
            self.assertIn("iproute2", resp.stdout + resp.stderr)

    def test_old_binary_timeout_and_nonroot(self):
        text = read("migrate-from-v1.sh")
        fn = extract_function(text, "old_binary_version")
        self.assertIn("runuser -u nobody", fn)
        self.assertIn("timeout 5", fn)
        self.assertNotIn('OLD_VERSION="$(/opt/hyperdns/hyperdns', text)
        with tempfile.TemporaryDirectory() as tmp:
            os.chmod(tmp, 0o755)
            good = Path(tmp) / "hyperdns"
            write(good, "#!/bin/sh\necho 'hyperdns 1.2.3'\n")
            resp = bash(f'{fn}\nold_binary_version "{good}"\n')
            self.assertIn("hyperdns 1.2.3", resp.stdout, resp.stderr)
            hung = Path(tmp) / "hung"
            write(hung, "#!/bin/sh\nsleep 30\n")
            start = time.time()
            resp = bash(f'{fn}\nold_binary_version "{hung}"; echo done\n',
                        timeout=20)
            self.assertIn("done", resp.stdout)
            self.assertLess(time.time() - start, 12,
                            "hung legacy binary was not timed out")


class OfflineSyncTest(unittest.TestCase):
    def test_offline_pairs_identical(self):
        pairs = [("scripts/install-offline.sh", "offline-bundle/install.sh"),
                 ("scripts/migrate-from-v1.sh",
                  "offline-bundle/migrate-from-v1.sh"),
                 ("scripts/restore.sh", "offline-bundle/scripts/restore.sh"),
                 ("scripts/uninstall.sh",
                  "offline-bundle/scripts/uninstall.sh"),
                 ("scripts/ssl_issue.sh",
                  "offline-bundle/scripts/ssl_issue.sh")]
        for a, b in pairs:
            self.assertEqual((ROOT / a).read_bytes(),
                             (ROOT / b).read_bytes(), f"{a} != {b}")

    def test_lorena_install_command_unchanged(self):
        text = read("install-rmd-node.sh")
        self.assertIn(
            "curl -fsSL https://github.com/RMDxRambod/RMD-Panel/"
            "releases/latest/download/install-rmd-node.sh | "
            "sudo bash -s -- install", text)


if __name__ == "__main__":
    unittest.main()
