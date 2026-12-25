#!/usr/bin/env python3
"""Round 11 regression tests (script side).

Bugs: root command injection via custom node data_dir,
panel .prev root execution / forgeable checksum, rollback
rescue snapshot deletion, node install without python3,
forged resolv marker, operation guard unconditional delete,
binary downloads without --max-filesize.
"""

import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


def read(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


def run(cmd, env=None, timeout=60, stdin=None):
    full = dict(os.environ)
    full.update(env or {})
    return subprocess.run(cmd, capture_output=True, text=True,
                          env=full, timeout=timeout, input=stdin)


class NodeDataDirInjectionTests(unittest.TestCase):
    def test_helper_values_shell_quoted_no_python(self):
        text = read("scripts/install-rmd-node.sh")
        # No python3/sed substitution into the root helper.
        block = text[text.index("write_update_units()"):]
        block = block[:block.index("write_manifest()")]
        self.assertNotIn("python3 -", block)
        self.assertNotIn("python3 <<", block)
        self.assertNotIn("sed -i", block)
        self.assertIn("printf '%q'", block)
        self.assertIn("replace_placeholder", block)
        self.assertIn("systemd_escape_path", block)
        # Lorena's frozen install entry point is untouched.
        self.assertNotIn("install-rmd-node.sh | sudo bash -s -- install\"",
                         text.replace(" ", ""))

    def test_escape_functions_neutralize_injection(self):
        text = read("scripts/install-rmd-node.sh")
        funcs = ""
        for name in ("systemd_escape_path", "replace_placeholder",
                     "normalize_config_path"):
            start = text.index(name + "()")
            funcs += text[start:text.index("\n}\n", start) + 3]
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            pwn = td / "pwn"
            script = funcs + f'''
INST_DIR_REAL=/opt/rmd-node-x
meta='/opt/rmd-node-x/data/$(touch {pwn})/update-staged.json'
printf 'META=__META__\\n' > "{td}/helper"
replace_placeholder "{td}/helper" "__META__" "$(printf '%q' "$meta")"
bash -c 'source "{td}/helper"; printf "%s" "$META"'
echo
systemd_escape_path "/opt/a b/%i/update-staged.json"
echo
normalize_config_path 'data/$(touch {pwn})/sub dir'
echo
'''
            proc = run(["bash", "-c", script])
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertFalse(pwn.exists(), "command injection executed")
            self.assertIn("$(touch", proc.stdout)
            # Round 12: \x20 escape, not quoting (quoted
            # PathExists is refused by systemd).
            self.assertIn(r"/opt/a\x20b/%%i/update-staged.json", proc.stdout)
            self.assertIn("sub dir", proc.stdout)


class PanelPrevPinTests(unittest.TestCase):
    def test_no_root_execution_of_prev(self):
        text = read("scripts/install-rmd-panel.sh")
        for line in text.splitlines():
            if "-version" in line and "rmd-panel.prev" in line:
                self.fail(f".prev executed: {line}")
            if 'timeout 5 "${INSTALL_DIR}/rmd-panel"' in line:
                self.fail(f"panel binary executed as root: {line}")
        self.assertIn("PREV_PIN_FILE", text)
        self.assertIn("verify_prev_pin", text)
        self.assertIn("binary_version_as_service", text)
        # Helper verifies against the root pin, not state file.
        helper = text[text.index("write_update_helper()"):]
        self.assertIn("rmd-panel.prev.pin", helper)
        self.assertNotIn('"previous_sha256"', helper.split("rollback)")[1]
                         .split("backup_dir=")[0])

    def test_rollback_rescue_keeps_snapshot_on_failure(self):
        text = read("scripts/install-rmd-panel.sh")
        self.assertIn("restore_rescue", text)
        self.assertIn("rescue_keep", text)
        # Post-stop helper failures go through rescue, which
        # only deletes keep_dir after a healthy restore.
        helper = text[text.index("rescue_keep()"):]
        self.assertIn("manual recovery set kept at", helper)
        self.assertNotIn('rm -rf "${keep_dir}"; fail "could not restore',
                         text)
        self.assertNotIn('rm -rf "${keep_dir}"; fail "could not install',
                         text)


class OperationGuardTests(unittest.TestCase):
    def test_guard_compare_delete_and_coverage(self):
        text = read("scripts/install-rmd-panel.sh")
        self.assertIn("clear_operation_guard_if_unchanged", text)
        self.assertIn("acquire_shell_operation_guard", text)
        self.assertIn("clear_operation()", text)
        # No unconditional guard removal remains.
        for line in text.splitlines():
            if 'rm -f "${INSTALL_DIR}/.update-operation.json"' in line \
                    or 'rm -f "${OPERATION}"' in line:
                # Only inside the compare-delete helpers.
                self.assertTrue(
                    "OPERATION_SNAPSHOT" in text[max(0, text.index(line) - 2000):text.index(line)]
                    or "OPERATION_GUARD_SNAPSHOT" in text[max(0, text.index(line) - 2000):text.index(line)],
                    line)


class ResolvMarkerTests(unittest.TestCase):
    def test_forged_panel_marker_ignored(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            panel = td / "panel"; panel.mkdir()
            for name in ("config.json", "data.db", "master.key"):
                (panel / name).write_text("x")
            # Forged service-writable marker: absent.
            (panel / ".resolv-backup").write_text("absent\n")
            systemd = td / "systemd"; systemd.mkdir()
            etc = td / "etc"; etc.mkdir()
            resolv = td / "resolv.conf"
            resolv.write_text("nameserver 1.1.1.1\n")
            dropin = td / "resolved.conf.d" / "rmd-panel.conf"
            dropin.parent.mkdir(); dropin.write_text("[Resolve]\n")
            stubs = td / "stubs"; stubs.mkdir()
            (stubs / "systemctl").write_text(
                "#!/bin/sh\ncase \"$1\" in is-active) exit 3;; "
                "list-unit-files) exit 0;; esac\nexit 0\n")
            (stubs / "systemctl").chmod(0o755)
            env = {"PATH": f"{stubs}:{os.environ['PATH']}",
                   "RMD_PANEL_DIR": str(panel),
                   "RMD_LOCK_FILE": str(td / "lock"),
                   "RMD_SYSTEMD_DIR": str(systemd),
                   "RMD_RESOLV_CONF": str(resolv),
                   "RMD_RESOLVED_DROPIN": str(dropin),
                   "RMD_ETC_DIR": str(etc)}
            proc = run(["bash", str(ROOT / "scripts/rmd.sh"), "uninstall"],
                       env=env, stdin="DELETE\n", timeout=120)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            # Forged "absent" must not delete resolv.conf.
            self.assertTrue(resolv.exists())
            self.assertEqual(resolv.read_text(), "nameserver 1.1.1.1\n")

    def test_installer_writes_root_marker(self):
        text = read("scripts/install-rmd-panel.sh")
        self.assertIn('RESOLV_MARKER_FILE="${ENV_DIR}/.resolv-backup"', text)
        self.assertNotIn('safe_write "${INSTALL_DIR}/.resolv-backup"', text)


class MaxFilesizeTests(unittest.TestCase):
    def test_binary_downloads_capped(self):
        for rel in ("scripts/install-rmd-panel.sh",
                    "scripts/install-rmd-node.sh",
                    "scripts/install.sh", "scripts/update.sh"):
            text = read(rel)
            self.assertIn("--max-filesize 268435456", text, rel)


if __name__ == "__main__":
    unittest.main()
