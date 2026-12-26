#!/usr/bin/env python3
"""Round 9 regression tests.

Bugs: panel symlink writes, backups symlink, node containment
(installer side), restore materialize cap + shared-filesystem
disk sum, node stop_verified + identity health, legacy marker
preservation + preflight, stale WAS_ACTIVE, bundle checksum
before exec, rmd port checks/rollback, ssl_issue hooks/email/
key mode. Go-side bugs (containment, ACME key, operation
guard race) are covered by round9 Go tests.
"""

import os
from pathlib import Path
import re
import stat
import subprocess
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


def read(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


def extract_function(text, name):
    start = text.index(f"\n{name}() {{") + 1
    depth = 0
    for i in range(start, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return text[start:i + 1]
    raise AssertionError(f"function {name} not closed")


def run_bash(script, env=None, cwd=None):
    full_env = dict(os.environ)
    full_env.update(env or {})
    return subprocess.run(
        ["bash", "-c", script], capture_output=True, text=True,
        env=full_env, cwd=cwd, timeout=60)


class PanelSymlinkWriteTests(unittest.TestCase):
    def test_no_direct_writes_to_plantable_names(self):
        text = read("scripts/install-rmd-panel.sh")
        for bad in ('> "${INSTALL_DIR}/default-node.desired"',
                    '> "${INSTALL_DIR}/.resolv-backup"',
                    'state_tmp="${INSTALL_DIR}/.update-state',
                    '"${INSTALL_DIR}/.rmd-panel.prev.new"',
                    '"${INSTALL_DIR}/.rmd-panel.rollback.new"',
                    'cp -f "${TMP_BIN}"'):
            self.assertNotIn(bad, text, bad)
        self.assertIn("safe_write()", text)
        self.assertIn("safe_copy()", text)
        self.assertIn('mktemp "$(dirname "${dest}")/.safe-write.XXXXXX"', text)
        # backups itself checked before use and before prune.
        self.assertIn("require_real_backups_dir", text)
        prune = text[text.index("prune"):]
        self.assertIn('[ ! -L "${INSTALL_DIR}/backups" ]', text)

    def test_safe_write_replaces_link_not_target(self):
        text = read("scripts/install-rmd-panel.sh")
        funcs = "\n".join(extract_function(text, name) for name in
                          ("fsync_path", "atomic_replace",
                           "safe_write", "safe_copy"))
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / "master.key"
            target.write_text("secret")
            dest = Path(td) / "default-node.desired"
            dest.symlink_to(target)
            src = Path(td) / "src.bin"
            src.write_text("binary")
            prev = Path(td) / "rmd-panel.prev"
            prev.symlink_to(target)
            proc = run_bash(
                funcs + f"""
printf 'on\\n' | safe_write "{dest}" 0600
safe_copy "{src}" "{prev}" 0755
""")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(target.read_text(), "secret")
            self.assertFalse(dest.is_symlink())
            self.assertEqual(dest.read_text(), "on\n")
            self.assertEqual(stat.S_IMODE(dest.stat().st_mode), 0o600)
            self.assertFalse(prev.is_symlink())
            self.assertEqual(prev.read_text(), "binary")


class NodeInstallerTests(unittest.TestCase):
    def test_backups_symlink_guarded(self):
        text = read("scripts/install-rmd-node.sh")
        self.assertIn("ensure_backups_dir()", text)
        self.assertIn("backups_dir_safe()", text)
        scrub = extract_function(text, "scrub_backups_join_codes")
        self.assertIn('[ -L "${INST_DIR}/backups" ]', scrub)
        self.assertIn('if [ -L "${d}" ]; then rm -f "${d}"; continue; fi',
                      scrub)
        prune = extract_function(text, "prune_backups")
        self.assertIn('[ -L "${INST_DIR}/backups" ]', prune)

    def test_scrub_never_follows_backups_symlink(self):
        text = read("scripts/install-rmd-node.sh")
        funcs = "\n".join(extract_function(text, name) for name in
                          ("backups_dir_safe", "scrub_backups_join_codes"))
        with tempfile.TemporaryDirectory() as td:
            outside = Path(td) / "outside"
            (outside / "pre-update-1").mkdir(parents=True)
            code = outside / "pre-update-1" / "panel-join-code"
            code.write_text("join-secret")
            inst = Path(td) / "inst"
            inst.mkdir()
            (inst / "backups").symlink_to(outside)
            proc = run_bash(
                f'warn() {{ echo "$@" >&2; }}\nINST_DIR="{inst}"\n'
                f'INST_DIR_REAL="{inst}"\n' + funcs +
                "\nscrub_backups_join_codes\n")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(code.read_text(), "join-secret")

    def test_containment_in_installer(self):
        text = read("scripts/install-rmd-node.sh")
        self.assertIn("config_path_contained()", text)
        self.assertIn("require_contained_config_path", text)
        load = extract_function(text, "load_panels")
        # Round 16: load goes through the nonreserved wrapper,
        # which itself calls require_contained_config_path.
        self.assertIn("require_nonreserved_config_path", load)

    def test_stop_verified_before_config_and_join_mutation(self):
        text = read("scripts/install-rmd-node.sh")
        add = text[text.index("add_or_join_connection()"):]
        add = add[:add.index("\ncmd_install() {")]
        self.assertLess(add.index("stop_verified"),
                        add.index("write_panel_join_code"))
        self.assertLess(add.index("stop_verified"),
                        add.index("write_node_config"))
        install = text[text.index("\ncmd_install() {"):]
        self.assertLess(install.index("stop_verified"),
                        install.index("if ! ensure_node_certificate"))
        self.assertLess(install.index("stop_verified"),
                        install.index("write_node_config"))

    def test_identity_health_not_just_active(self):
        text = read("scripts/install-rmd-node.sh")
        identity = extract_function(text, "node_identity_ok")
        self.assertIn("MainPID", identity)
        self.assertIn("/proc/${main_pid}/exe", identity)
        self.assertIn("ActiveEnterTimestamp", identity)
        self.assertIn("started_at", identity)
        self.assertIn("-version", identity)
        stays = extract_function(text, "service_stays_up")
        self.assertIn("node_identity_ok", stays)


class RestoreTests(unittest.TestCase):
    def test_materialize_cap_and_disk_sum_contract(self):
        text = read("scripts/restore.sh")
        self.assertIn("materialized", text)
        self.assertIn("once certificate links are followed", text)
        self.assertLess(text.index("materialized > MAX_BYTES"),
                        text.index("output.open('xb')"))
        self.assertIn("os.stat(dest).st_dev", text)
        self.assertIn("entry[1] += needed", text)

    def test_symlink_materialization_cannot_bypass_cap(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            big = td / "big.pem"
            with open(big, "wb") as fh:
                fh.truncate(1100 * 1024 * 1024)  # sparse 1.1 GiB
            archive = td / "backup.tar.gz"
            with tarfile.open(archive, "w:gz") as tar:
                for name, data in (("data.db", b"db"), ("master.key", b"k")):
                    info = tarfile.TarInfo(name)
                    info.size = len(data)
                    import io
                    tar.addfile(info, io.BytesIO(data))
                tar.add(big, arcname="certs/big.pem")
                for i in range(2):
                    info = tarfile.TarInfo(f"certs/link{i}.pem")
                    info.type = tarfile.SYMTYPE
                    info.linkname = "big.pem"
                    tar.addfile(info)
            proc = subprocess.run(
                ["bash", str(ROOT / "scripts/restore.sh"),
                 "--check", str(archive)],
                capture_output=True, text=True, timeout=120)
            self.assertNotEqual(proc.returncode, 0)
            # Round 15: on a small tmpfs the pre-extraction
            # scratch-space check refuses even earlier; either
            # refusal proves the cap cannot be bypassed.
            out = proc.stdout + proc.stderr
            self.assertTrue("2 GiB" in out
                            or "Not enough free space to stage" in out,
                            out)


class LegacyInstallerTests(unittest.TestCase):
    def check_legacy(self, rel):
        text = read(rel)
        # Preflight before wipe; markers preserved across wipe.
        self.assertLess(text.index("preflight_domain_email_port\n"),
                        text.index('rm -rf "${INSTALL_DIR}"'))
        self.assertLess(text.index("PRESERVED_RESOLV_MARKER="),
                        text.index('rm -rf "${INSTALL_DIR}"'))
        self.assertIn('"${INSTALL_DIR}/.resolv-backup"', text)
        self.assertIn('"${INSTALL_DIR}/.firewall-backup"', text)
        self.assertIn("validate_email()", text)
        self.assertIn("port_is_free()", text)
        self.assertIn("ss -tln", text)
        # Email written via JSON, not raw sed interpolation only.
        self.assertIn("WPDNS_EMAIL", text)

    def test_install_preflight_and_markers(self):
        self.check_legacy("scripts/install.sh")

    def test_install_offline_preflight_and_markers(self):
        self.check_legacy("scripts/install-offline.sh")

    def test_offline_checksum_mandatory_before_exec(self):
        text = read("scripts/install-offline.sh")
        self.assertIn("checksum is MANDATORY", text)
        self.assertLess(text.index("checksum verified"),
                        text.index('chmod +x "${SRC_BIN}"'))
        self.assertLess(text.index("checksum verified"),
                        text.index('"${SRC_BIN}" -version'))

    def test_migrate_checksum_before_exec(self):
        text = read("scripts/migrate-from-v1.sh")
        self.assertLess(text.index("binary checksum verified"),
                        text.index('chmod +x "${MIGRATE_BIN}"'))
        self.assertLess(text.index("binary checksum verified"),
                        text.index('"${MIGRATE_BIN}" -version'))


class UpdateWasActiveTests(unittest.TestCase):
    def test_state_reread_before_stop_and_start(self):
        text = read("scripts/update.sh")
        self.assertIn("refresh_was_active()", text)
        stop_block = text.index('systemctl stop "$SERVICE" || die')
        self.assertLess(text.rindex("refresh_was_active", 0, stop_block),
                        stop_block)
        start_block = text.index('systemctl start "$SERVICE"')
        self.assertLess(text.rindex("refresh_was_active", 0, start_block),
                        start_block)
        self.assertIn("UNEXPECTED_ACTIVE", text)
        self.assertIn('systemctl restart "$SERVICE"', text)


class RmdPortTests(unittest.TestCase):
    def test_daemon_decides_port_not_hardcoded_list(self):
        # Round 10: no hardcoded reserved/occupied pre-check in
        # the CLI (it rejected 8080 and stopped-service ports the
        # daemon allows); ValidatePort+ProbeBind in the daemon
        # decide via the PUT, before persist.
        text = read("scripts/rmd.sh")
        set_port = extract_function(text, "set_port")
        self.assertNotIn("RMD_RESERVED_PORTS", text)
        self.assertNotIn("port_occupied", text)
        # Rollback restores the old port (round 16: its own
        # rmd_port_rollback function, armed by set_port).
        self.assertIn("rollback", set_port)
        rollback = extract_function(text, "rmd_port_rollback")
        self.assertGreaterEqual(rollback.count("control_call PUT"), 2)
        self.assertGreaterEqual(set_port.count("control_call PUT"), 1)

    def run_rmd_port(self, port, ss_output=""):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            panel = td / "panel"
            panel.mkdir()
            (panel / "config.json").write_text('{"web_port": 28443}')
            stubs = td / "stubs"
            stubs.mkdir()
            (stubs / "ss").write_text(
                f"#!/bin/sh\ncat <<'EOF'\n{ss_output}\nEOF\n")
            (stubs / "systemctl").write_text("#!/bin/sh\nexit 0\n")
            for stub in stubs.iterdir():
                stub.chmod(0o755)
            env = {
                "PATH": f"{stubs}:{os.environ['PATH']}",
                "RMD_PANEL_DIR": str(panel),
                "RMD_LOCK_FILE": str(td / "lock"),
                "RMD_CTRL_SOCK": str(td / "missing.sock"),
            }
            return subprocess.run(
                ["bash", str(ROOT / "scripts/rmd.sh"), "port", str(port)],
                capture_output=True, text=True, env={**os.environ, **env},
                timeout=30)

    def test_reserved_port_not_refused_by_cli(self):
        # 443 reaches the daemon decision (here: missing control
        # socket), it is not refused by a CLI reserved list.
        proc = self.run_rmd_port(443)
        self.assertNotEqual(proc.returncode, 0)
        self.assertNotIn("رزرو", proc.stdout + proc.stderr)

    def test_occupied_port_not_refused_by_cli_ss(self):
        proc = self.run_rmd_port(
            28444, "LISTEN 0 4096 0.0.0.0:28444 0.0.0.0:*")
        self.assertNotEqual(proc.returncode, 0)
        self.assertNotIn("اشغال", proc.stdout + proc.stderr)


class SslIssueTests(unittest.TestCase):
    def test_inactive_service_stays_down_email_used_key_tight(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            stubs = td / "stubs"
            stubs.mkdir()
            log = td / "calls.log"
            (stubs / "systemctl").write_text(f"""#!/bin/sh
echo "systemctl $*" >> "{log}"
case "$1" in
  is-active) exit 3 ;;
esac
exit 0
""")
            (stubs / "acme.sh").write_text(f"""#!/bin/sh
echo "acme $*" >> "{log}"
case "$*" in
  *--install-cert*)
    key=""; cert=""
    while [ $# -gt 0 ]; do
      case "$1" in
        --key-file) key="$2" ;;
        --fullchain-file) cert="$2" ;;
      esac
      shift
    done
    printf 'key' > "$key"
    printf 'cert' > "$cert"
    ;;
esac
exit 0
""")
            (stubs / "socat").write_text("#!/bin/sh\nexit 0\n")
            for stub in stubs.iterdir():
                stub.chmod(0o755)
            dest = td / "certs"
            dest.mkdir()
            key = dest / "key.pem"
            key.write_text("old")
            key.chmod(0o644)
            env = {**os.environ,
                   "PATH": f"{stubs}:{os.environ['PATH']}",
                   "HOME": str(td)}
            proc = subprocess.run(
                ["bash", str(ROOT / "scripts/ssl_issue.sh"),
                 "dns.example.com", "admin@example.com", str(dest)],
                capture_output=True, text=True, env=env, timeout=30)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            calls = log.read_text()
            self.assertIn("--register-account -m admin@example.com", calls)
            # Round 10: hooks check service state at RUN time;
            # the hook text mentions start/stop, but with the
            # service inactive nothing was executed against it.
            executed = [ln for ln in calls.splitlines()
                        if ln.startswith("systemctl ")]
            self.assertEqual(executed, [])
            self.assertIn("is-active --quiet", calls)
            self.assertEqual(stat.S_IMODE(key.stat().st_mode), 0o600)


class BundleSyncTests(unittest.TestCase):
    def test_bundle_copies_identical(self):
        for canonical, bundle in (
                ("scripts/install-offline.sh", "offline-bundle/install.sh"),
                ("scripts/migrate-from-v1.sh",
                 "offline-bundle/migrate-from-v1.sh"),
                ("scripts/restore.sh", "offline-bundle/scripts/restore.sh"),
                ("scripts/uninstall.sh",
                 "offline-bundle/scripts/uninstall.sh"),
                ("scripts/ssl_issue.sh",
                 "offline-bundle/scripts/ssl_issue.sh")):
            self.assertEqual(read(canonical), read(bundle),
                             f"{canonical} != {bundle}")


if __name__ == "__main__":
    unittest.main()
